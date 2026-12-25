package com.github.unidbg.linux.signal;

import com.github.unidbg.Emulator;
import com.github.unidbg.linux.thread.SignalWaiter;
import com.github.unidbg.signal.SigSet;
import com.github.unidbg.signal.SignalOps;
import com.github.unidbg.signal.UnixSigSet;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadDispatcher;
import com.github.unidbg.thread.Waiter;
import org.apache.commons.codec.binary.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The signals of the process: what it does on each, and those that wait, for one of its threads or for any.
 */
public class Signals {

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

    static long bit(int signum) {
        return 1L << (signum - 1);
    }

    private final Emulator<?> emulator;
    private final Map<Integer, SigAction> actions = new HashMap<>();
    private final PendingSignals processPending = new PendingSignals();
    private final SignalTimers timers;

    public Signals(Emulator<?> emulator) {
        this.emulator = emulator;
        this.timers = new SignalTimers(this, () -> emulator.getThreadDispatcher().getRunNanos());
    }

    public SignalTimers getTimers() {
        return timers;
    }

    public SigAction getAction(int signum) {
        return actions.get(signum);
    }

    public void setAction(int signum, SigAction action) {
        actions.put(signum, action);
    }

    /**
     * @return a copy of what the process does on each signal, for {@link #setActions(Map)}
     */
    public Map<Integer, SigAction> getActions() {
        return new HashMap<>(actions);
    }

    public void setActions(Map<Integer, SigAction> actions) {
        this.actions.clear();
        this.actions.putAll(actions);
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

    private static boolean isBlocked(SignalOps signalOps, int signum) {
        SigSet mask = signalOps.getSigMaskSet();
        return mask != null && mask.containsSigNumber(signum);
    }

    /**
     * @return the signals the thread waits for in rt_sigtimedwait, which takes them before any handler.
     */
    private static SigSet getAwaited(Task task) {
        List<com.github.unidbg.signal.SignalTask> handlers = task.getSignalTaskList();
        Waiter waiter = handlers.isEmpty() ? task.getWaiter() : handlers.get(handlers.size() - 1).getWaiter();
        return waiter instanceof SignalWaiter ? ((SignalWaiter) waiter).getSignals() : new UnixSigSet(0);
    }

    /**
     * Sends a signal to a thread.
     *
     * @return whether a handler is to run
     */
    public boolean send(Task task, SignalInfo info) {
        int signum = info.getSignum();
        SignalOps signalOps = emulator.getThreadDispatcher().getSignalOps(task);
        if (getAwaited(task).containsSigNumber(signum) || isBlocked(signalOps, signum)) {
            addPending(getPending(signalOps), info);
            return false;
        }
        SigAction action = actions.get(signum);
        if (action != null && action.hasHandler()) {
            task.addSignalTask(new SignalTask(signum, action, take(info), this));
            return true;
        }
        if ((action == null || !action.isIgnored()) &&
                signum != SIGPIPE && // which the VM blocks in the threads of an app
                signum != SIGCHLD && signum != SIGCONT && signum != SIGURG && signum != SIGWINCH) {
            log.warn("Signal {} has no handler, on a device it ends or stops the process. It goes on, LR={}", signum, emulator.getContext().getLRPointer());
        } else {
            timers.onIgnored(signum);
            info.onIgnored();
        }
        return false;
    }

    /**
     * Sends a signal to the process, for one of its threads: the main thread, unless it blocks it, else another one that
     * does not or that waits for it. When all of them block it, it waits for the first that takes it.
     *
     * @return whether a handler is to run
     */
    public boolean sendToProcess(SignalInfo info) {
        ThreadDispatcher dispatcher = emulator.getThreadDispatcher();
        Map<SignalOps, Task> threads = new LinkedHashMap<>();
        Task main = getThread(0);
        if (main != null) {
            threads.put(dispatcher.getSignalOps(main), main);
        }
        for (Task task : dispatcher.getTaskList()) {
            if (!task.isFinish()) {
                threads.putIfAbsent(dispatcher.getSignalOps(task), task);
            }
        }
        int signum = info.getSignum();
        for (Map.Entry<SignalOps, Task> entry : threads.entrySet()) {
            if (!isBlocked(entry.getKey(), signum) || getAwaited(entry.getValue()).containsSigNumber(signum)) {
                return send(entry.getValue(), info);
            }
        }
        addPending(processPending, info);
        return false;
    }

    /**
     * @param tid 0 for the main thread
     * @return null without such a thread
     */
    final Task getThread(int tid) {
        return emulator.getThreadDispatcher().getTask(tid);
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

    /**
     * @return the signals that the thread blocks
     */
    public long getMask(Task task) {
        SigSet mask = emulator.getThreadDispatcher().getSignalOps(task).getSigMaskSet();
        return mask == null ? 0 : mask.getMask();
    }

    /**
     * Changes the mask of a thread, and sends it the signals that waited for that.
     *
     * @return whether a handler is to run
     */
    public boolean setMask(Task task, long mask) {
        SignalOps signalOps = emulator.getThreadDispatcher().getSignalOps(task);
        SigSet sigMaskSet = new UnixSigSet(mask & ~(bit(SIGKILL) | bit(SIGSTOP)));
        signalOps.setSigMaskSet(sigMaskSet);
        boolean handled = false;
        SignalInfo info;
        while ((info = removePending(signalOps, ~(sigMaskSet.getMask() | getAwaited(task).getMask()))) != null) {
            handled |= send(task, info);
        }
        return handled;
    }

}
