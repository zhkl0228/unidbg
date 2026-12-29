package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.linux.signal.Signals;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.thread.GuestProcess;
import com.github.unidbg.thread.GuestProcesses;
import com.github.unidbg.thread.RunnableTask;
import com.github.unidbg.thread.Task;
import com.github.unidbg.unix.BlockingSyscallHandler;
import com.github.unidbg.unix.DebugRegisters;
import com.github.unidbg.unix.HardwareBreakpoints;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.UnixSyscallHandler;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * What a process does with ptrace to the threads of another one: stop them, and read and write their registers. Frida has a
 * child that shares its memory do so with its own threads, and some apps have one attach to them for no debugger to do it.
 * The only stop that a tracer is told of is the one of attaching.
 */
final class ThreadTracing {

    private static final Logger log = LoggerFactory.getLogger(ThreadTracing.class);

    private static final int PTRACE_TRACEME = 0;
    private static final int PTRACE_CONT = 7;
    private static final int PTRACE_ATTACH = 16;
    private static final int PTRACE_DETACH = 17;
    private static final int PTRACE_GETREGSET = 0x4204;
    private static final int PTRACE_SETREGSET = 0x4205;

    private static final int NT_PRSTATUS = 1;
    private static final int NT_ARM_HW_BREAK = 0x402;
    private static final int NT_ARM_HW_WATCH = 0x403;
    private static final int REGISTERS_SIZE = 34 * 8; // user_pt_regs: x0 to x30, sp, pc and pstate
    private static final int PC = 32 * 8;

    private static final int SIGCONT = 18;

    private static final class Tracee {

        private final GuestProcess tracer;
        private final GuestProcess process;
        private final Task task;

        private boolean stopped = true;
        private boolean told; // of the stop

        Tracee(GuestProcess tracer, GuestProcess process, Task task) {
            this.tracer = tracer;
            this.process = process;
            this.task = task;
            task.suspend();
        }

        void resume() {
            if (stopped) {
                stopped = false;
                task.resume();
            }
        }

        boolean hasEnded() {
            return process.isEnded() || task.isFinish();
        }

        /**
         * @return what has the registers of the thread: a signal handler, when one runs
         */
        RunnableTask getRunnable() {
            List<SignalTask> handlers = task.getSignalTaskList();
            return handlers.isEmpty() ? task : handlers.get(handlers.size() - 1);
        }
    }

    private final Emulator<?> emulator;
    private final Map<Integer, Tracee> tracees = new HashMap<>();

    ThreadTracing(Emulator<?> emulator) {
        this.emulator = emulator;
    }

    private GuestProcesses getProcesses() {
        return emulator.getThreadDispatcher().getProcesses();
    }

    /**
     * @return what the system call returns
     */
    int call(int request, int tid, Pointer addr, Pointer data) {
        if (request == PTRACE_TRACEME) { // the parent does not trace it
            log.info("ptrace PTRACE_TRACEME, LR={}", emulator.getContext().getLRPointer());
            return 0;
        }
        if (request == PTRACE_ATTACH) {
            return attach(tid);
        }
        Tracee tracee = findTracee(tid);
        if (tracee == null || !tracee.stopped) {
            return -UnixEmulator.ESRCH;
        }
        switch (request) {
            case PTRACE_DETACH:
                tracees.remove(tid);
            case PTRACE_CONT: {
                long signal = UnidbgPointer.nativeValue(data);
                if (signal != 0 && signal != SIGCONT) {
                    log.warn("A thread that is traced goes on without the signal: request={}, tid={}, signal={}, LR={}", request, tid, signal, emulator.getContext().getLRPointer());
                }
                tracee.resume();
                return 0;
            }
            case PTRACE_GETREGSET:
            case PTRACE_SETREGSET: {
                int type = (int) UnidbgPointer.nativeValue(addr);
                if ((type == NT_ARM_HW_BREAK || type == NT_ARM_HW_WATCH) && emulator.is64Bit()) {
                    return getProcesses().ask(tracee.process, () -> transferDebugState(tracee.task, request == PTRACE_SETREGSET, type == NT_ARM_HW_WATCH, data));
                }
                RunnableTask runnable = tracee.getRunnable();
                if (type != NT_PRSTATUS || emulator.is32Bit() || !runnable.isContextSaved()) {
                    log.warn("ptrace does not have these registers: request=0x{}, tid={}, type=0x{}, task={}, LR={}", Integer.toHexString(request), tid, Integer.toHexString(type), tracee.task, emulator.getContext().getLRPointer());
                    return -UnixEmulator.EPERM; // after which Frida goes on with those that there are
                }
                UnidbgPointer registers = (UnidbgPointer) data.getPointer(0);
                int size = (int) Math.min(data.getLong(8), REGISTERS_SIZE);
                if (request == PTRACE_GETREGSET) {
                    registers.write(0, readRegisters(runnable), 0, size);
                } else {
                    writeRegisters(runnable, registers.getByteArray(0, size));
                }
                data.setLong(8, size);
                return 0;
            }
            default:
                log.warn("ptrace fails with EIO for a request that is not implemented: request=0x{}, tid={}, addr={}, data={}, LR={}", Integer.toHexString(request), tid, addr, data, emulator.getContext().getLRPointer());
                return -UnixEmulator.EIO;
        }
    }

    /**
     * @param data struct iovec
     */
    private int transferDebugState(Task thread, boolean writes, boolean watches, Pointer data) {
        HardwareBreakpoints breakpoints = ((UnixSyscallHandler<?>) emulator.getSyscallHandler()).getHardwareBreakpoints(emulator);
        DebugRegisters registers = breakpoints.get(thread);
        HardwareDebugState state = new HardwareDebugState(registers, watches);
        Pointer buffer = data.getPointer(0);
        int size = (int) Math.min(data.getLong(8), HardwareDebugState.SIZE);
        if (writes) {
            int error = state.write(buffer.getByteArray(0, size));
            if (error != 0) {
                return error;
            }
            if (!breakpoints.set(thread, registers)) {
                return -UnixEmulator.ENOSPC;
            }
        } else {
            buffer.write(0, state.read(), 0, size);
        }
        data.setLong(8, size);
        return 0;
    }

    /**
     * @return null for a thread that the current process does not trace
     */
    private Tracee findTracee(int tid) {
        Tracee tracee = tracees.get(tid);
        return tracee != null && tracee.tracer == getProcesses().getCurrent() ? tracee : null;
    }

    private int attach(int tid) {
        GuestProcesses processes = getProcesses();
        GuestProcess tracer = processes.getCurrent();
        for (GuestProcess process : processes.getRunning()) {
            Task task = processes.ask(process, () -> emulator.getThreadDispatcher().getTask(tid));
            if (task != null) {
                if (process == tracer || tracees.containsKey(tid)) {
                    return -UnixEmulator.EPERM;
                }
                tracees.put(tid, new Tracee(tracer, process, task));
                return 0;
            }
        }
        return -UnixEmulator.ESRCH;
    }

    boolean isTracee(int tid) {
        return findTracee(tid) != null;
    }

    /**
     * @return the process that traces the thread, 0 without one
     */
    int getTracer(int tid) {
        Tracee tracee = tracees.get(tid);
        return tracee == null ? 0 : tracee.tracer.getPid();
    }

    /**
     * What wait4 does for a thread that is traced.
     *
     * @param status gets how it has stopped or ended, null for nobody to know
     */
    int waitFor(int tid, Pointer status, boolean waits) {
        Tracee tracee = tracees.get(tid);
        return BlockingSyscallHandler.waitFor(emulator, () -> tracee.stopped && !tracee.told || tracee.hasEnded(), () -> {
            if (tracee.hasEnded()) {
                tracees.remove(tid);
            }
            tracee.told = true;
            if (status != null) {
                status.setInt(0, tracee.hasEnded() ? tracee.process.getWaitStatus() : Signals.SIGSTOP << 8 | 0x7f);
            }
            return tid;
        }, waits);
    }

    /**
     * The threads go on that the process has traced.
     */
    void onProcessEnd(GuestProcess process) {
        tracees.values().removeIf(tracee -> {
            if (tracee.tracer == process) {
                tracee.resume();
            }
            return tracee.tracer == process || tracee.process == process && tracee.tracer.isEnded();
        });
    }

    private static final int[] REGISTERS = new int[33];

    static {
        for (int i = 0; i < 29; i++) {
            REGISTERS[i] = Arm64Const.UC_ARM64_REG_X0 + i;
        }
        REGISTERS[29] = Arm64Const.UC_ARM64_REG_X29;
        REGISTERS[30] = Arm64Const.UC_ARM64_REG_LR;
        REGISTERS[31] = Arm64Const.UC_ARM64_REG_SP;
        REGISTERS[32] = Arm64Const.UC_ARM64_REG_PC;
    }

    /**
     * A system call that waits is made again once the thread goes on, so the thread is at the instruction for it.
     */
    private byte[] readRegisters(RunnableTask task) {
        Backend backend = emulator.getBackend();
        ByteBuffer buffer = ByteBuffer.allocate(REGISTERS_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        task.withContext(emulator, () -> {
            for (int register : REGISTERS) {
                buffer.putLong(backend.reg_read(register).longValue());
            }
            buffer.putLong(backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).intValue() & 0xffffffffL);
        });
        if (task.getWaiter() != null) {
            buffer.putLong(PC, buffer.getLong(PC) - 4);
        }
        return buffer.array();
    }

    private void writeRegisters(RunnableTask task, byte[] registers) {
        byte[] old = readRegisters(task);
        if (Arrays.equals(Arrays.copyOf(old, registers.length), registers)) {
            return; // a system call goes on waiting
        }
        Backend backend = emulator.getBackend();
        ByteBuffer buffer = ByteBuffer.wrap(old).order(ByteOrder.LITTLE_ENDIAN);
        buffer.duplicate().put(registers);
        task.withContext(emulator, () -> {
            for (int register : REGISTERS) {
                backend.reg_write(register, buffer.getLong());
            }
            backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, buffer.getLong() & 0xf0000000L);
            task.saveContext(emulator);
        });
        if (task.getWaiter() != null) {
            task.getWaiter().onThreadEnd();
            task.setWaiter(emulator, null);
        }
    }

}
