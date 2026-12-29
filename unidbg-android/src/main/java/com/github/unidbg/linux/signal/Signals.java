package com.github.unidbg.linux.signal;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.GuestFaultException;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.linux.syscall.TrappedSyscallException;
import com.github.unidbg.signal.AbstractSignalTask;
import com.github.unidbg.signal.AbstractSignals;
import com.github.unidbg.signal.AlternateStack;
import com.github.unidbg.signal.SigSet;
import com.github.unidbg.signal.SignalContext;
import com.github.unidbg.signal.SignalOps;
import com.github.unidbg.signal.UnixSigSet;
import com.github.unidbg.thread.GuestProcess;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadDispatcher;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;
import org.apache.commons.codec.binary.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Map;

/**
 * The signals of the process, with those that wait, for one of its threads or for any.
 */
public class Signals extends AbstractSignals<SigAction> {

    private static final Logger log = LoggerFactory.getLogger(Signals.class);

    private static final int SIGILL = 4;
    private static final int SIGTRAP = 5;
    private static final int SIGBUS = 7;
    public static final int SIGKILL = 9;
    private static final int SIGSEGV = 11;
    public static final int SIGPIPE = 13;
    public static final int SIGALRM = 14;
    public static final int SIGCHLD = 17;
    private static final int SIGCONT = 18;
    public static final int SIGSTOP = 19;
    private static final int SIGTSTP = 20;
    private static final int SIGTTIN = 21;
    private static final int SIGTTOU = 22;
    private static final int SIGURG = 23;
    private static final int SIGWINCH = 28;
    private static final int SIGSYS = 31;

    /**
     * What the VM has all threads of an app block: a thread of its own waits for SIGQUIT and SIGUSR1.
     */
    public static final long BLOCKED_IN_APP = bit(3) | bit(10) | bit(SIGPIPE);

    private static final long IGNORED_BY_DEFAULT = bit(SIGCHLD) | bit(SIGCONT) | bit(SIGURG) | bit(SIGWINCH);

    private static final long STOPPING = bit(SIGSTOP) | bit(SIGTSTP) | bit(SIGTTIN) | bit(SIGTTOU);

    /** The si_code of a kill and of a tgkill. */
    public static final int SI_USER = 0;
    public static final int SI_TKILL = -6;
    /** The si_code of a sigqueue. */
    private static final int SI_QUEUE = -1;
    /** The si_code of a timer of timer_create. */
    private static final int SI_TIMER = -2;
    /** The si_code of a signal that no process sent. */
    private static final int SI_KERNEL = 0x80;
    /** The si_code of the SIGCHLD of a child that called _exit, and of one that a signal has ended. */
    private static final int CLD_EXITED = 1;
    private static final int CLD_KILLED = 2;

    /** The si_code of the signals of a fault. */
    private static final int SEGV_MAPERR = 1;
    private static final int SEGV_ACCERR = 2;
    private static final int BUS_ADRALN = 1;
    private static final int TRAP_BRKPT = 1;
    private static final int TRAP_HWBKPT = 4;
    private static final int ILL_ILLOPC = 1;
    private static final int SYS_SECCOMP = 1;

    public static final int SIGINFO_SIZE = 128;

    private final PendingSignals processPending = new PendingSignals();
    private final SignalTimers timers;

    public Signals(Emulator<?> emulator) {
        super(emulator, IGNORED_BY_DEFAULT, bit(SIGSEGV) | bit(SIGBUS));
        this.timers = new SignalTimers(this, () -> emulator.getThreadDispatcher().getRunNanos());
    }

    public SignalTimers getTimers() {
        return timers;
    }

    /**
     * @return the siginfo of the SIGCHLD that the parent of a child gets when it exits
     */
    public byte[] createChildInfo(GuestProcess child) {
        boolean killed = child.getSignal() != 0;
        ByteBuffer buffer = createBuffer(SIGCHLD, killed ? CLD_KILLED : CLD_EXITED);
        buffer.putInt(child.getPid()).putInt(child.getUser()).putInt(killed ? child.getSignal() : child.getStatus()); // si_pid, si_uid and si_status
        return buffer.array();
    }

    byte[] createTimerInfo(int signum, int id, long value) {
        ByteBuffer buffer = createBuffer(signum, SI_TIMER);
        buffer.putInt(id).putInt(0); // si_timerid and si_overrun
        if (emulator.is64Bit()) {
            buffer.putLong(value);
        } else {
            buffer.putInt((int) value);
        }
        return buffer.array();
    }

    SignalInfo createKernelInfo(int signum) {
        return new SignalInfo(createBuffer(signum, SI_KERNEL).array());
    }

    /**
     * @return where what is particular to the kind of signal starts in a siginfo, which may have pointers
     */
    int getInfoOffset() {
        return emulator.is64Bit() ? 16 : 12;
    }

    /**
     * @return the size of the siginfo that a call for a child fills, up to si_status
     */
    public int getChildInfoSize() {
        return getInfoOffset() + 12;
    }

    /**
     * @return the struct signalfd_siginfo that a file gives for a siginfo, which has the same size
     */
    public byte[] toFileInfo(byte[] info) {
        ByteBuffer from = ByteBuffer.wrap(info).order(ByteOrder.LITTLE_ENDIAN);
        ByteBuffer buffer = ByteBuffer.allocate(SIGINFO_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        int signum = from.getInt(), errno = from.getInt(), code = from.getInt();
        from.position(getInfoOffset());
        buffer.putInt(signum).putInt(errno).putInt(code).putInt(from.getInt()).putInt(from.getInt()); // up to ssi_pid and ssi_uid
        if (signum == SIGCHLD && (code == CLD_EXITED || code == CLD_KILLED)) {
            buffer.putInt(40, from.getInt()); // ssi_status
        } else if (code == SI_TIMER) {
            buffer.putLong(12, 0); // it has no ssi_pid and ssi_uid
            from.position(getInfoOffset());
            buffer.putInt(24, from.getInt()).putInt(32, from.getInt()); // ssi_tid and ssi_overrun
            putValue(buffer, from);
        } else if (code == SI_QUEUE || code == SI_TKILL) {
            putValue(buffer, from);
        } else if (code != SI_USER && code != SI_KERNEL) {
            throw new UnsupportedOperationException("signalfd signum=" + signum + ", code=" + code + ", info=" + Hex.encodeHexString(info));
        }
        return buffer.array();
    }

    private void putValue(ByteBuffer buffer, ByteBuffer from) {
        int value = from.getInt(from.position());
        buffer.putInt(44, value); // ssi_int
        buffer.putLong(48, emulator.is64Bit() ? from.getLong() : value & 0xffffffffL); // ssi_ptr, of the same union
    }

    /**
     * @return a siginfo, at the position of what is particular to the kind of signal
     */
    private ByteBuffer createBuffer(int signum, int code) {
        ByteBuffer buffer = ByteBuffer.allocate(SIGINFO_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(signum).putInt(0).putInt(code); // si_signo, si_errno and si_code
        buffer.position(getInfoOffset());
        return buffer;
    }

    public SignalInfo createInfo(int signum, int code) {
        ByteBuffer buffer = createBuffer(signum, code);
        int uid = ((AndroidSyscallHandler) emulator.getSyscallHandler()).getCredentials().getUid();
        buffer.putInt(emulator.getPid()).putInt(uid); // si_pid and si_uid
        return new SignalInfo(buffer.array());
    }

    private PendingSignals getPending(SignalOps signalOps) {
        SigSet pending = signalOps.getSigPendingSet();
        if (pending == null) {
            pending = new PendingSignals();
            signalOps.setSigPendingSet(pending);
        }
        return (PendingSignals) pending;
    }

    /**
     * Sends a signal to a thread.
     *
     * @return whether a handler is to run
     */
    public boolean send(Task task, SignalInfo info) {
        int signum = info.getSignum();
        if (isHeld(task, signum)) {
            addPending(getPending(emulator.getThreadDispatcher().getSignalOps(task)), info);
            return false;
        }
        SigAction action = getAction(signum);
        if (action != null && action.hasHandler()) {
            addHandler(task, new SignalTask(signum, action, take(info), null, this));
            return true;
        }
        boolean isChild = emulator.getThreadDispatcher().getProcesses().isChild();
        if (isIgnored(signum) || signum == SIGPIPE && !isChild) { // which the VM blocks in the threads of an app
            onIgnored(info);
        } else if (isChild && (STOPPING & bit(signum)) == 0) {
            emulator.getThreadDispatcher().killProcess(signum);
        } else {
            log.warn("Signal {} has no handler, on a device it ends or stops the process. It goes on, LR={}", signum, emulator.getContext().getLRPointer());
        }
        return false;
    }

    @Override
    public int getSignum(GuestFaultException fault) {
        switch (fault.getKind()) {
            case UNMAPPED:
            case DENIED:
                return SIGSEGV;
            case UNALIGNED:
                return SIGBUS;
            case BREAKPOINT:
            case HARDWARE_BREAKPOINT:
            case WATCHPOINT:
                return SIGTRAP;
            case UNDEFINED:
                return SIGILL;
            case SYSCALL:
                return SIGSYS;
            default:
                throw new IllegalArgumentException(fault.getKind().name(), fault);
        }
    }

    private static int getCode(GuestFaultException fault) {
        switch (fault.getKind()) {
            case UNMAPPED:
                return SEGV_MAPERR;
            case DENIED:
                return SEGV_ACCERR;
            case UNALIGNED:
                return BUS_ADRALN;
            case BREAKPOINT:
                return TRAP_BRKPT;
            case HARDWARE_BREAKPOINT:
            case WATCHPOINT:
                return TRAP_HWBKPT;
            case UNDEFINED:
                return ILL_ILLOPC;
            case SYSCALL:
                return SYS_SECCOMP;
            default:
                throw new IllegalArgumentException(fault.getKind().name(), fault);
        }
    }

    @Override
    protected AbstractSignalTask createHandler(int signum, SigAction action, GuestFaultException fault) {
        ByteBuffer buffer = createBuffer(signum, getCode(fault));
        if (emulator.is64Bit()) {
            buffer.putLong(fault.getAddress()); // si_addr
        } else {
            buffer.putInt((int) fault.getAddress());
        }
        if (fault instanceof TrappedSyscallException) {
            TrappedSyscallException call = (TrappedSyscallException) fault;
            buffer.putInt(call.getNumber()).putInt(call.getArch()); // si_syscall and si_arch
            buffer.putInt(4, call.getData()); // si_errno
        }
        return new SignalTask(signum, action, buffer.array(), fault, this);
    }

    @Override
    protected SignalContext createContext() {
        return emulator.is64Bit() ? new LinuxSignalContext64(emulator, this) : new LinuxSignalContext32(emulator, this);
    }

    private static final int SS_ONSTACK = 1;
    private static final int SS_DISABLE = 2;

    private static final int MINSIGSTKSZ_64 = 5120;
    private static final int MINSIGSTKSZ_32 = 2048;

    /**
     * @param ss    struct sigaltstack
     * @param flags those of a thread that has the stack
     */
    void writeStack(Pointer ss, AlternateStack stack, int flags) {
        int pointerSize = emulator.getPointerSize();
        ss.setInt(pointerSize, stack == null ? SS_DISABLE : flags);
        if (emulator.is64Bit()) {
            ss.setLong(0, stack == null ? 0 : stack.getAddress());
            ss.setLong(pointerSize * 2L, stack == null ? 0 : stack.getSize());
        } else {
            ss.setInt(0, stack == null ? 0 : (int) stack.getAddress());
            ss.setInt(pointerSize * 2L, stack == null ? 0 : (int) stack.getSize());
        }
    }

    /**
     * @return null when the struct has the thread do without
     */
    AlternateStack readStack(Pointer ss) {
        int pointerSize = emulator.getPointerSize();
        int flags = ss.getInt(pointerSize);
        if (flags == SS_DISABLE) {
            return null;
        }
        if (emulator.is64Bit()) {
            return new AlternateStack(ss.getLong(0), ss.getLong(pointerSize * 2L));
        }
        return new AlternateStack(ss.getInt(0) & 0xffffffffL, ss.getInt(pointerSize * 2L) & 0xffffffffL);
    }

    /**
     * @param ss  struct sigaltstack, null to only ask
     * @param old null when the caller does not ask
     * @return 0 or the negative errno
     */
    public int changeAlternateStack(Task thread, Pointer ss, Pointer old) {
        SignalOps signalOps = emulator.getThreadDispatcher().getSignalOps(thread);
        AlternateStack last = signalOps.getAlternateStack();
        boolean onStack = last != null && last.contains(emulator.getContext().getStackPointer().peer);
        if (ss != null) {
            if (onStack) {
                return -UnixEmulator.EPERM;
            }
            int flags = ss.getInt(emulator.getPointerSize());
            if (flags != 0 && flags != SS_ONSTACK && flags != SS_DISABLE) {
                log.warn("sigaltstack flags=0x{}, LR={}", Integer.toHexString(flags), emulator.getContext().getLRPointer());
                return -UnixEmulator.EINVAL;
            }
            AlternateStack stack = readStack(ss);
            if (stack != null && stack.getSize() < (emulator.is64Bit() ? MINSIGSTKSZ_64 : MINSIGSTKSZ_32)) {
                return -UnixEmulator.ENOMEM;
            }
            signalOps.setAlternateStack(stack);
        }
        if (old != null) {
            writeStack(old, last, onStack ? SS_ONSTACK : 0);
        }
        return 0;
    }

    private void onIgnored(SignalInfo info) {
        timers.onIgnored(info.getSignum());
        info.onIgnored();
    }

    @Override
    protected void drop(Task thread, int signum) {
        SignalInfo info;
        while ((info = removePending(emulator.getThreadDispatcher().getSignalOps(thread), bit(signum))) != null) {
            onIgnored(info);
        }
    }

    /**
     * Sends a signal to the process, for one of its threads. When all of them block it, it waits for the first that takes
     * it.
     *
     * @return whether a handler is to run
     */
    public boolean sendToProcess(SignalInfo info) {
        Task receiver = findReceiver(info.getSignum());
        if (receiver != null) {
            return send(receiver, info);
        }
        addPending(processPending, info);
        return false;
    }

    private long totalPending;

    private void addPending(PendingSignals pending, SignalInfo info) {
        if (pending.add(info)) {
            totalPending++;
        }
    }

    /**
     * @return how many signals had to wait so far, for any thread
     */
    public long getTotalPending() {
        return totalPending;
    }

    /**
     * @return the mask of the signals that wait for the thread or for any.
     */
    public long getPendingMask(SignalOps signalOps) {
        return getPending(signalOps).getMask() | processPending.getMask();
    }

    /**
     * @param thread null for the main thread when that does not run any more
     * @return what /proc/self/stat tells: the signals that wait for the thread, those that it blocks, those that the process
     * ignores and those that it has a handler for
     */
    public long[] getStatusMasks(Task thread) {
        SignalOps signalOps = getSignalOps(thread);
        long ignored = 0, handled = 0;
        for (Map.Entry<Integer, SigAction> entry : getActions().entrySet()) {
            ignored |= entry.getValue().isIgnored() ? bit(entry.getKey()) : 0;
            handled |= entry.getValue().hasHandler() ? bit(entry.getKey()) : 0;
        }
        SigSet mask = signalOps.getSigMaskSet();
        return new long[]{getPending(signalOps).getMask(), mask == null ? 0 : mask.getMask(), ignored, handled};
    }

    private SignalOps getSignalOps(Task thread) {
        ThreadDispatcher dispatcher = emulator.getThreadDispatcher();
        return thread == null ? dispatcher : dispatcher.getSignalOps(thread);
    }

    /**
     * Adds the lines of /proc/self/status about signals.
     *
     * @param limit how many may wait
     */
    public void appendStatus(StringBuilder status, Task thread, long limit) {
        long[] masks = getStatusMasks(thread);
        status.append("SigQ:\t").append(processPending.size() + getPending(getSignalOps(thread)).size()).append('/').append(limit).append('\n');
        appendMask(status, "SigPnd", masks[0]);
        appendMask(status, "ShdPnd", processPending.getMask());
        appendMask(status, "SigBlk", masks[1]);
        appendMask(status, "SigIgn", masks[2]);
        appendMask(status, "SigCgt", masks[3]);
    }

    private static void appendMask(StringBuilder status, String name, long mask) {
        status.append(name).append(String.format(":\t%016x\n", mask));
    }

    /**
     * @return the siginfo of the first signal of the set that waits for the thread, else of the first for any, null
     * without one.
     */
    public byte[] take(SignalOps signalOps, long set) {
        SignalInfo info = removePending(signalOps, set);
        return info == null ? null : take(info);
    }

    private byte[] take(SignalInfo info) {
        timers.onTaken(info.getSignum());
        return info.take();
    }

    private SignalInfo removePending(SignalOps signalOps, long set) {
        for (PendingSignals pending : new PendingSignals[]{getPending(signalOps), processPending}) {
            for (int signum : new UnixSigSet(pending.getMask() & set)) {
                return pending.remove(signum);
            }
        }
        return null;
    }

    @Override
    public boolean setMask(Task task, long mask) {
        SignalOps signalOps = emulator.getThreadDispatcher().getSignalOps(task);
        signalOps.setSigMaskSet(new UnixSigSet(mask & ~(bit(SIGKILL) | bit(SIGSTOP))));
        long awaited = getAwaited(task).getMask();
        boolean handled = false;
        SignalInfo info;
        while ((info = removePending(signalOps, ~(getMask(task) | awaited))) != null) { // a handler can block the next one
            handled |= send(task, info);
        }
        return handled;
    }

}
