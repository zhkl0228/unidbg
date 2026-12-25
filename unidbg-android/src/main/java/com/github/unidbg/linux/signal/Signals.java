package com.github.unidbg.linux.signal;

import com.github.unidbg.Emulator;
import com.github.unidbg.signal.AbstractSignals;
import com.github.unidbg.signal.SigSet;
import com.github.unidbg.signal.SignalOps;
import com.github.unidbg.signal.UnixSigSet;
import com.github.unidbg.thread.Task;
import org.apache.commons.codec.binary.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * The signals of the process, with those that wait, for one of its threads or for any.
 */
public class Signals extends AbstractSignals<SigAction> {

    private static final Logger log = LoggerFactory.getLogger(Signals.class);

    public static final int SIGKILL = 9;
    public static final int SIGPIPE = 13;
    public static final int SIGALRM = 14;
    public static final int SIGCHLD = 17;
    private static final int SIGCONT = 18;
    public static final int SIGSTOP = 19;
    private static final int SIGURG = 23;
    static final int SIGVTALRM = 26;
    static final int SIGPROF = 27;
    private static final int SIGWINCH = 28;

    private static final long IGNORED_BY_DEFAULT = bit(SIGCHLD) | bit(SIGCONT) | bit(SIGURG) | bit(SIGWINCH);

    /** The si_code of a kill and of a tgkill. */
    public static final int SI_USER = 0;
    public static final int SI_TKILL = -6;
    /** The si_code of a sigqueue. */
    private static final int SI_QUEUE = -1;
    /** The si_code of a timer of timer_create. */
    private static final int SI_TIMER = -2;
    /** The si_code of a signal that no process sent. */
    private static final int SI_KERNEL = 0x80;
    /** The si_code of the SIGCHLD of a child that called _exit. */
    private static final int CLD_EXITED = 1;

    public static final int SIGINFO_SIZE = 128;

    private final PendingSignals processPending = new PendingSignals();
    private final SignalTimers timers;

    public Signals(Emulator<?> emulator) {
        super(emulator, IGNORED_BY_DEFAULT);
        this.timers = new SignalTimers(this, () -> emulator.getThreadDispatcher().getRunNanos());
    }

    public SignalTimers getTimers() {
        return timers;
    }

    /**
     * @return the siginfo of the SIGCHLD that the parent of a child gets when it exits
     */
    public byte[] createChildInfo(int pid, int status) {
        ByteBuffer buffer = createBuffer(SIGCHLD, CLD_EXITED);
        buffer.putInt(pid).putInt(0).putInt(status); // si_pid, si_uid and si_status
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
        if (signum == SIGCHLD && code == CLD_EXITED) {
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
        buffer.putInt(emulator.getPid()).putInt(0); // si_pid and si_uid, getuid gives 0 too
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
            addHandler(task, new SignalTask(signum, action, take(info), this));
            return true;
        }
        if (isIgnored(signum) || signum == SIGPIPE) { // which the VM blocks in the threads of an app
            onIgnored(info);
        } else {
            log.warn("Signal {} has no handler, on a device it ends or stops the process. It goes on, LR={}", signum, emulator.getContext().getLRPointer());
        }
        return false;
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

    /**
     * @return whether a handler of the signal is to run or has not returned yet
     */
    final boolean isHandled(int signum) {
        return emulator.getThreadDispatcher().getTaskList().stream().flatMap(task -> task.getSignalTaskList().stream())
                .anyMatch(task -> ((SignalTask) task).getSignum() == signum);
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
