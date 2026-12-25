package com.github.unidbg.ios.signal;

import com.github.unidbg.Emulator;
import com.github.unidbg.signal.AbstractSignals;
import com.github.unidbg.signal.SigSet;
import com.github.unidbg.signal.SignalOps;
import com.github.unidbg.signal.UnixSigSet;
import com.github.unidbg.thread.Task;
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
    private static final int SIGKILL = 9;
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

    private static final int SIGINFO_SIZE = 104;

    public Signals(Emulator<?> emulator) {
        super(emulator, IGNORED_BY_DEFAULT);
    }

    /**
     * @param signum 0 only asks whether a process or a thread is there
     */
    public static boolean isValid(int signum) {
        return signum >= 0 && signum <= LAST_SIGNAL;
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
            if (signum != SIGCONT) {
                log.warn("Signal {} has no handler, on a device it ends or stops the process. It goes on, LR={}", signum, emulator.getContext().getLRPointer());
            }
            return false;
        }
        if (action.isForOnce() && signum != SIGILL && signum != SIGTRAP) {
            setAction(signum, action.toDefault());
        }
        addHandler(thread, new SignalTask(signum, action, createInfo(signum), this));
        return true;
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

    private byte[] createInfo(int signum) {
        ByteBuffer buffer = ByteBuffer.allocate(SIGINFO_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(signum).putInt(0).putInt(0); // si_signo, si_errno and si_code
        buffer.putInt(emulator.getPid()).putInt(0).putInt(signum); // si_pid, si_uid and si_status, getuid gives 0 too
        return buffer.array();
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
