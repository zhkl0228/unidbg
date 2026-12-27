package com.github.unidbg.ios.signal;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.GuestFaultException;
import com.github.unidbg.signal.AbstractSignalTask;
import com.github.unidbg.signal.AbstractSignals;
import com.github.unidbg.signal.AlternateStack;
import com.github.unidbg.signal.SigSet;
import com.github.unidbg.signal.SignalContext;
import com.github.unidbg.signal.SignalOps;
import com.github.unidbg.signal.UnixSigSet;
import com.github.unidbg.thread.Task;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * The signals of the process. One that is blocked waits for the thread that it was sent to, once, however often it came.
 */
public class Signals extends AbstractSignals<SigAction> {

    private static final Logger log = LoggerFactory.getLogger(Signals.class);

    private static final int SIGILL = 4;
    private static final int SIGTRAP = 5;
    private static final int SIGABRT = 6;
    private static final int SIGKILL = 9;
    private static final int SIGBUS = 10;
    private static final int SIGSEGV = 11;
    public static final int SIGSYS = 12;
    public static final int SIGPIPE = 13;
    private static final int SIGURG = 16;
    private static final int SIGSTOP = 17;
    private static final int SIGCONT = 19;
    private static final int SIGCHLD = 20;
    private static final int SIGIO = 23;
    private static final int SIGWINCH = 28;
    private static final int SIGINFO = 29;
    private static final int LAST_SIGNAL = 31;

    private static final long NEVER_BLOCKED = bit(SIGKILL) | bit(SIGSTOP);
    private static final long IGNORED_BY_DEFAULT = bit(SIGURG) | bit(SIGCONT) | bit(SIGCHLD) | bit(SIGIO) | bit(SIGWINCH) | bit(SIGINFO);

    /**
     * What a thread of a workqueue blocks: all but SIGILL to SIGPIPE.
     */
    public static final long WORKER_MASK = 0xffffffffL & ~(bit(SIGPIPE + 1) - bit(SIGILL) | NEVER_BLOCKED);

    static final int SIGINFO_SIZE = 104;
    private static final int ADDRESS_OFFSET = 24;

    /** The si_code of the signals of a fault. */
    private static final int SEGV_ACCERR = 2;
    private static final int BUS_ADRALN = 1;
    private static final int ILL_ILLTRP = 2;

    private final Runnable abort;

    /**
     * @param abort what SIGABRT does without a handler
     */
    public Signals(Emulator<?> emulator, Runnable abort) {
        super(emulator, IGNORED_BY_DEFAULT, bit(SIGSEGV) | bit(SIGBUS));
        this.abort = abort;
    }

    /**
     * @param signum 0 only asks whether a process or a thread is there
     */
    public static boolean isValid(int signum) {
        return signum >= 0 && signum <= LAST_SIGNAL;
    }

    /**
     * @return whether a process may choose the signal, to send it or to handle it
     */
    public static boolean isForHandler(int signum) {
        return signum > 0 && isValid(signum) && (NEVER_BLOCKED & bit(signum)) == 0;
    }

    @Override
    protected void drop(Task thread, int signum) {
        take(thread, bit(signum));
    }

    private SigSet getPending(Task thread) {
        SignalOps signalOps = emulator.getThreadDispatcher().getSignalOps(thread);
        SigSet pending = signalOps.getSigPendingSet();
        if (pending == null) {
            pending = new UnixSigSet(0);
            signalOps.setSigPendingSet(pending);
        }
        return pending;
    }

    /**
     * @return the signals that wait for the thread
     */
    public long getPendingMask(Task thread) {
        return getPending(thread).getMask();
    }

    /**
     * @return the first signal of the set that waited for the thread, 0 without one
     */
    public int take(Task thread, long set) {
        SigSet pending = getPending(thread);
        for (int signum : new UnixSigSet(pending.getMask() & set)) {
            pending.removeSigNumber(signum);
            return signum;
        }
        return 0;
    }

    /**
     * Sends a signal to a thread.
     *
     * @return whether a handler is to run
     */
    public boolean send(Task thread, int signum) {
        if (isIgnored(signum) && signum != SIGCONT) {
            return false; // also when the thread blocks it
        }
        if (isHeld(thread, signum)) {
            getPending(thread).addSigNumber(signum);
            return false;
        }
        SigAction action = getAction(signum);
        if (action == null || !action.hasHandler()) {
            if (signum == SIGABRT) {
                abort.run();
            }
            if (signum != SIGCONT) {
                log.warn("Signal {} has no handler, on a device it ends or stops the process. It goes on, LR={}", signum, emulator.getContext().getLRPointer());
            }
            return false;
        }
        ByteBuffer info = createInfo(signum, 0);
        info.putInt(emulator.getPid()).putInt(0).putInt(signum); // si_pid, si_uid and si_status, getuid gives 0 too
        addHandler(thread, createHandler(signum, action, info, null));
        return true;
    }

    private SignalTask createHandler(int signum, SigAction action, ByteBuffer info, GuestFaultException fault) {
        if (action.isForOnce() && signum != SIGILL && signum != SIGTRAP) {
            setAction(signum, action.toDefault());
        }
        return new SignalTask(signum, action, info.array(), fault, this);
    }

    @Override
    protected int getSignum(GuestFaultException fault) {
        switch (fault.getKind()) {
            case UNMAPPED:
                return SIGSEGV;
            case DENIED:
            case UNALIGNED:
                return SIGBUS;
            case BREAKPOINT:
                return SIGTRAP;
            case UNDEFINED:
                return SIGILL;
            default:
                throw new IllegalArgumentException(fault.getKind().name(), fault);
        }
    }

    /**
     * @return the si_code, which for a breakpoint is none
     */
    private static int getCode(GuestFaultException fault) {
        switch (fault.getKind()) {
            case UNMAPPED:
                return SEGV_ACCERR;
            case DENIED:
            case UNALIGNED:
                return BUS_ADRALN;
            case BREAKPOINT:
                return 0;
            case UNDEFINED:
                return ILL_ILLTRP;
            default:
                throw new IllegalArgumentException(fault.getKind().name(), fault);
        }
    }

    @Override
    protected AbstractSignalTask createHandler(int signum, SigAction action, GuestFaultException fault) {
        ByteBuffer info = createInfo(signum, getCode(fault));
        info.putLong(ADDRESS_OFFSET, fault.getAddress());
        return createHandler(signum, action, info, fault);
    }

    @Override
    protected SignalContext createContext() {
        return new DarwinSignalContext(emulator, this);
    }

    static final int SS_ONSTACK = 1;
    private static final int SS_DISABLE = 4;

    private static final int MINSIGSTKSZ = 32768;

    /**
     * @param ss  struct sigaltstack, null to only ask
     * @param old null when the caller does not ask
     * @return 0 or the negative errno
     */
    public int changeAlternateStack(Task thread, Pointer ss, Pointer old) {
        SignalOps signalOps = emulator.getThreadDispatcher().getSignalOps(thread);
        AlternateStack last = signalOps.getAlternateStack();
        boolean onStack = last != null && last.contains(emulator.getContext().getStackPointer().peer);
        if (old != null) { // also when the change fails
            old.setLong(0, last == null ? 0 : last.getAddress());
            old.setLong(8, last == null ? 0 : last.getSize());
            old.setInt(16, last == null ? SS_DISABLE : onStack ? SS_ONSTACK : 0);
        }
        if (ss == null) {
            return 0;
        }
        int flags = ss.getInt(16);
        if (flags != 0 && flags != SS_DISABLE || flags == SS_DISABLE && onStack) {
            return -UnixEmulator.EINVAL;
        }
        if (flags == SS_DISABLE) {
            signalOps.setAlternateStack(null);
            return 0;
        }
        if (onStack) {
            return -UnixEmulator.EPERM;
        }
        AlternateStack stack = new AlternateStack(ss.getLong(0), ss.getLong(8));
        if (stack.getSize() < MINSIGSTKSZ) {
            return -UnixEmulator.ENOMEM;
        }
        signalOps.setAlternateStack(stack);
        return 0;
    }

    /**
     * Sends a signal to the process, for one of its threads. When all of them block it, it waits for the main thread.
     *
     * @return whether a handler is to run
     */
    public boolean sendToProcess(int signum) {
        Task receiver = findReceiver(signum);
        return send(receiver == null ? getThreads().iterator().next() : receiver, signum);
    }

    /**
     * @return a siginfo, at the position of si_pid
     */
    private static ByteBuffer createInfo(int signum, int code) {
        ByteBuffer buffer = ByteBuffer.allocate(SIGINFO_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(signum).putInt(0).putInt(code); // si_signo, si_errno and si_code
        return buffer;
    }

    @Override
    public boolean setMask(Task thread, long mask) {
        emulator.getThreadDispatcher().getSignalOps(thread).setSigMaskSet(new UnixSigSet(mask & ~NEVER_BLOCKED));
        long awaited = getAwaited(thread).getMask();
        boolean handled = false;
        int signum;
        while ((signum = take(thread, ~(getMask(thread) | awaited))) != 0) { // a handler can block the next one
            handled |= send(thread, signum);
        }
        return handled;
    }

}
