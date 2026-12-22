package com.github.unidbg.ktr;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.TraceHook;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.memory.MemRegion;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.thread.RunnableTask;
import com.github.unidbg.thread.Task;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

import java.io.File;
import java.io.IOException;
import java.io.PrintStream;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Records every instruction executed in a module's executable segments to a KernelTrace .ktr file,
 * which Cortex from <a href="https://github.com/SoyBeanMilkx/KernelTrace">KernelTrace</a> opens. ARM64 only;
 * {@link Emulator#traceCode()} lists what each backend misses.
 * <p>
 * How unidbg execution maps onto the KernelTrace records:
 * <ul>
 * <li>tid is the id of the dispatched unidbg task. Each task object (one per eFunc / callFunction run,
 * one per emulated thread) is one invocation.</li>
 * <li>A step record holds x0-x30, sp and nzcv before the instruction executes. Registers unchanged since
 * the previous record of the same thread are left out, except in full frames: the first record of an
 * invocation, the first record after a signal handler switch, every 1024th record of a thread, the record
 * after an svc, and the first record after code outside the traced ranges ran.</li>
 * <li>Execution leaves the traced ranges by a B / BL / BR / BLR / RET to an address outside them. Like ktrace,
 * such an exit returns to LR as it is then: the next instruction for BL / BLR, x30 for the others. The record
 * that comes back there is flagged EXT_RETURN, and each exit returning into the ranges counts in ext_skips.</li>
 * <li>A RET to {@link Emulator#getReturnAddress()} ends the task's function. Like ktrace, a FUNC_RETURN
 * record follows at the return address; RET changes nothing but PC, so it carries the RET step's registers.</li>
 * </ul>
 * Code entered from outside the traced ranges anywhere else (callbacks) is recorded too, where ktrace would
 * skip it.
 */
public class KtrTracer implements CodeHook, TraceHook {

    /**
     * Starts tracing the executable segments of the module into the file;
     * {@link #stopTrace()} writes the trailer and closes it.
     */
    public static KtrTracer trace(Emulator<?> emulator, Module module, File ktrFile) {
        if (!emulator.is64Bit()) {
            throw new UnsupportedOperationException("KTR traces are ARM64 only");
        }
        List<long[]> ranges = new ArrayList<>();
        for (MemRegion region : module.getRegions()) {
            if ((region.perms & UnicornConst.UC_PROT_EXEC) != 0) {
                ranges.add(new long[]{region.begin, region.end});
            }
        }
        ranges.sort(Comparator.comparingLong(range -> range[0]));
        KtrTracer tracer = new KtrTracer(emulator, ktrFile, ranges);
        emulator.getBackend().hook_add_new(tracer, ranges.get(0)[0], ranges.get(ranges.size() - 1)[1] - 1, emulator);
        try {
            tracer.output = new KtrOutput(ktrFile, emulator.getPid(), module.base, 0, module.name, ranges);
        } catch (IOException e) {
            tracer.detach();
            throw new IllegalStateException("Cannot create ktr file: " + ktrFile, e);
        }
        return tracer;
    }

    private static final int FULL_FRAME_INTERVAL = 1024;

    private static final int[] REG_IDS = new int[KtrOutput.REG_COUNT];

    private static final int NZCV_INDEX = 32;

    static {
        for (int i = 0; i <= 28; i++) {
            REG_IDS[i] = Arm64Const.UC_ARM64_REG_X0 + i;
        }
        REG_IDS[29] = Arm64Const.UC_ARM64_REG_X29;
        REG_IDS[30] = Arm64Const.UC_ARM64_REG_X30;
        REG_IDS[31] = Arm64Const.UC_ARM64_REG_SP;
        REG_IDS[NZCV_INDEX] = Arm64Const.UC_ARM64_REG_NZCV;
    }

    private static class ThreadState {
        final int tid;
        Task task;
        int invocation;
        RunnableTask context;
        final long[] regs = new long[KtrOutput.REG_COUNT];
        long records;
        boolean hasPrev;
        long prevPc;
        int prevInsn;
        /**
         * The previous step jumped out of the traced ranges.
         */
        boolean exited;
        /**
         * Where exits that have not come back yet return to, latest first.
         */
        final Deque<Long> resumePoints = new ArrayDeque<>();

        ThreadState(int tid) {
            this.tid = tid;
        }
    }

    private final Emulator<?> emulator;
    private final File ktrFile;
    private final List<long[]> ranges;
    private final long returnAddress;
    private final Map<Integer, ThreadState> threads = new HashMap<>();
    private final long[] cur = new long[KtrOutput.REG_COUNT];

    private KtrOutput output;
    private UnHook unHook;
    private Task lastTask;
    private ThreadState lastThread;
    private int nextInvocation = 1;
    private long totalSteps;
    private long extSkips;
    private boolean finished;

    private KtrTracer(Emulator<?> emulator, File ktrFile, List<long[]> ranges) {
        this.emulator = emulator;
        this.ktrFile = ktrFile;
        this.ranges = ranges;
        this.returnAddress = emulator.getReturnAddress();
    }

    @Override
    public void hook(Backend backend, long address, int size, Object user) {
        Task task = emulator.get(Task.TASK_KEY);
        if (task == null) {
            throw new IllegalStateException("No dispatched task at pc=0x" + Long.toHexString(address));
        }
        ThreadState thread = lastThread;
        if (task != lastTask) {
            thread = threads.get(task.getId());
            if (thread == null) {
                thread = new ThreadState(task.getId());
                threads.put(thread.tid, thread);
            }
            lastTask = task;
            lastThread = thread;
        }
        RunnableTask context = emulator.getThreadDispatcher().getRunningTask();
        boolean full = false;
        int flags = 0;
        if (thread.task != task) {
            thread.task = task;
            thread.invocation = nextInvocation++;
            thread.context = context;
            thread.exited = false;
            thread.resumePoints.clear();
            full = true;
        } else {
            if (thread.context != context) {
                thread.context = context;
                full = true;
            }
            if (thread.exited) {
                full = true;
                if (!thread.resumePoints.isEmpty() && thread.resumePoints.peek() == address) {
                    thread.resumePoints.pop();
                    flags = KtrOutput.REC_EXT_RETURN;
                }
            } else if (thread.hasPrev && address == thread.prevPc + 4 && isSvc(thread.prevInsn)) {
                full = true;
            }
        }
        for (int i = 0; i < NZCV_INDEX; i++) {
            cur[i] = backend.reg_read(REG_IDS[i]).longValue();
        }
        // NZCV is 32 bits wide; the unicorn backend returns varying garbage in the upper half
        cur[NZCV_INDEX] = backend.reg_read(REG_IDS[NZCV_INDEX]).intValue() & 0xffffffffL;
        int insn = readInsn(backend, address);
        emit(thread, address, insn, flags, full);
        totalSteps++;
        thread.hasPrev = true;
        thread.prevPc = address;
        thread.prevInsn = insn;

        thread.exited = false;

        if ((insn & 0xfffffc1f) == 0xd65f0000 && cur[(insn >>> 5) & 0x1f] == returnAddress) { // RET Xn
            emit(thread, returnAddress, readInsn(backend, returnAddress), KtrOutput.REC_FUNC_RETURN, true);
            thread.task = null;
            thread.hasPrev = false;
        } else if (jumpsOut(insn, address)) {
            thread.exited = true;
            long resume = isCall(insn) ? address + 4 : cur[30];
            if (inRanges(resume)) {
                thread.resumePoints.push(resume);
                extSkips++;
            }
        }
    }

    /**
     * Whether the instruction at the address, about to run with the registers in {@link #cur}, jumps out of the
     * traced ranges: B / BL imm26, BR / BLR / RET Xn. Conditional branches are left out: no sample leaves the
     * ranges with one.
     */
    private boolean jumpsOut(int insn, long address) {
        long target;
        if ((insn & 0x7c000000) == 0x14000000) { // B, BL
            int offset = (insn << 6) >> 4; // imm26 sign-extended, times 4
            target = address + offset;
        } else if ((insn & 0xff9ffc1f) == 0xd61f0000) { // BR, BLR, RET
            target = cur[(insn >>> 5) & 0x1f];
        } else {
            return false;
        }
        return !inRanges(target);
    }

    private boolean inRanges(long address) {
        for (long[] range : ranges) {
            if (address >= range[0] && address < range[1]) {
                return true;
            }
        }
        return false;
    }

    private void emit(ThreadState thread, long pc, int insn, int flags, boolean full) {
        long mask;
        if (full || thread.records % FULL_FRAME_INTERVAL == 0) {
            mask = KtrOutput.ALL_REGS_MASK;
            flags |= KtrOutput.REC_FULL_REGS;
        } else {
            mask = 0;
            for (int i = 0; i < KtrOutput.REG_COUNT; i++) {
                if (cur[i] != thread.regs[i]) {
                    mask |= 1L << i;
                }
            }
        }
        System.arraycopy(cur, 0, thread.regs, 0, KtrOutput.REG_COUNT);
        try {
            output.writeRecord(System.nanoTime(), pc, mask, thread.tid, insn, flags, thread.invocation, cur);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot write ktr file: " + ktrFile, e);
        }
        thread.records++;
    }

    private static int readInsn(Backend backend, long address) {
        byte[] bytes = backend.mem_read(address, 4);
        return (bytes[0] & 0xff) | (bytes[1] & 0xff) << 8 | (bytes[2] & 0xff) << 16 | (bytes[3] & 0xff) << 24;
    }

    /**
     * BL imm26, BLR Xn
     */
    private static boolean isCall(int insn) {
        return (insn & 0xfc000000) == 0x94000000 || (insn & 0xfffffc1f) == 0xd63f0000;
    }

    /**
     * SVC #imm16
     */
    private static boolean isSvc(int insn) {
        return (insn & 0xffe0001f) == 0xd4000001;
    }

    private static class MapsLine {
        final long start;
        final long end;
        final int perms;
        final long offset;
        final String path;

        MapsLine(long start, long end, int perms, long offset, String path) {
            this.start = start;
            this.end = end;
            this.perms = perms;
            this.offset = offset;
            this.path = path;
        }
    }

    /**
     * /proc/pid/maps of the emulated process. The offset column is the region start minus the module base
     * rather than a file offset, because Cortex derives a module's base as start - offset.
     */
    private String buildMaps() {
        Memory memory = emulator.getMemory();
        List<MapsLine> lines = new ArrayList<>();
        for (Module module : memory.getLoadedModules()) {
            for (MemRegion region : module.getRegions()) {
                lines.add(new MapsLine(region.begin, region.end, region.perms, region.begin - module.base, module.getPath()));
            }
        }
        List<MapsLine> anonymous = new ArrayList<>();
        for (MemoryMap map : memory.getMemoryMap()) {
            long end = map.base + map.size;
            boolean overlaps = false;
            for (MapsLine line : lines) {
                if (Math.max(map.base, line.start) < Math.min(end, line.end)) {
                    overlaps = true;
                    break;
                }
            }
            if (!overlaps) {
                anonymous.add(new MapsLine(map.base, end, map.prot, 0, ""));
            }
        }
        lines.addAll(anonymous);
        lines.sort(Comparator.comparingLong(line -> line.start));
        StringBuilder builder = new StringBuilder();
        for (MapsLine line : lines) {
            builder.append(String.format("%08x-%08x %c%c%cp %08x 00:00 0", line.start, line.end,
                    (line.perms & UnicornConst.UC_PROT_READ) != 0 ? 'r' : '-',
                    (line.perms & UnicornConst.UC_PROT_WRITE) != 0 ? 'w' : '-',
                    (line.perms & UnicornConst.UC_PROT_EXEC) != 0 ? 'x' : '-',
                    line.offset));
            if (!line.path.isEmpty()) {
                builder.append(' ').append(line.path);
            }
            builder.append('\n');
        }
        return builder.toString();
    }

    @Override
    public void onAttach(UnHook unHook) {
        if (this.unHook != null) {
            throw new IllegalStateException();
        }
        this.unHook = unHook;
    }

    @Override
    public void detach() {
        if (unHook != null) {
            unHook.unhook();
            unHook = null;
        }
    }

    @Override
    public void setRedirect(PrintStream redirect) {
        throw new UnsupportedOperationException("KtrTracer writes the binary file it was created with");
    }

    /**
     * Detaches the hook, writes the trailer and closes the file.
     */
    @Override
    public void stopTrace() {
        detach();
        if (finished) {
            return;
        }
        finished = true;
        try {
            output.finish(totalSteps, extSkips, KtrOutput.CFG_NO_SNAP | KtrOutput.CFG_NO_VEC, buildMaps());
            output.close();
        } catch (IOException e) {
            throw new IllegalStateException("Cannot finish ktr file: " + ktrFile, e);
        }
    }
}
