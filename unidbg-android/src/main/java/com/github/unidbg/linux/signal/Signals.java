package com.github.unidbg.linux.signal;

import com.github.unidbg.Emulator;
import com.github.unidbg.linux.thread.SignalWaiter;
import com.github.unidbg.signal.SigSet;
import com.github.unidbg.signal.SignalOps;
import com.github.unidbg.signal.UnixSigSet;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadDispatcher;
import com.github.unidbg.thread.Waiter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The signals of the process: what it does on each, and those that wait, for one of its threads or for any.
 */
public class Signals {

    private static final Logger log = LoggerFactory.getLogger(Signals.class);

    public static final int SIGKILL = 9;
    public static final int SIGCHLD = 17;
    private static final int SIGCONT = 18;
    public static final int SIGSTOP = 19;
    private static final int SIGURG = 23;
    private static final int SIGWINCH = 28;

    /** The si_code of a kill and of a tgkill. */
    public static final int SI_USER = 0;
    public static final int SI_TKILL = -6;
    /** The si_code of the SIGCHLD of a child that called _exit. */
    private static final int CLD_EXITED = 1;

    public static final int SIGINFO_SIZE = 128;

    static long bit(int signum) {
        return 1L << (signum - 1);
    }

    private final Emulator<?> emulator;
    private final Map<Integer, SigAction> actions = new HashMap<>();
    private final PendingSignals processPending = new PendingSignals();

    public Signals(Emulator<?> emulator) {
        this.emulator = emulator;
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
        ByteBuffer buffer = ByteBuffer.wrap(createInfo(SIGCHLD, CLD_EXITED)).order(ByteOrder.LITTLE_ENDIAN);
        buffer.position(emulator.is64Bit() ? 16 : 12);
        buffer.putInt(pid).putInt(0).putInt(status); // si_pid, si_uid and si_status
        return buffer.array();
    }

    public byte[] createInfo(int signum, int code) {
        ByteBuffer buffer = ByteBuffer.allocate(SIGINFO_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(signum).putInt(0).putInt(code); // si_signo, si_errno and si_code
        if (emulator.is64Bit()) {
            buffer.putInt(0); // what follows has pointers
        }
        buffer.putInt(emulator.getPid()).putInt(0); // si_pid and si_uid, getuid gives 0 too
        return buffer.array();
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
        Waiter waiter = task.getWaiter();
        return waiter instanceof SignalWaiter ? ((SignalWaiter) waiter).getSignals() : new UnixSigSet(0);
    }

    /**
     * Sends a signal to a thread.
     *
     * @return whether a handler is to run
     */
    public boolean send(Task task, int signum, byte[] info) {
        SignalOps signalOps = emulator.getThreadDispatcher().getSignalOps(task);
        if (getAwaited(task).containsSigNumber(signum) || isBlocked(signalOps, signum)) {
            getPending(signalOps).add(signum, info);
            return false;
        }
        SigAction action = actions.get(signum);
        if (action != null && action.hasHandler()) {
            task.addSignalTask(new SignalTask(signum, action, info, this));
            return true;
        }
        if ((action == null || !action.isIgnored()) &&
                signum != SIGCHLD && signum != SIGCONT && signum != SIGURG && signum != SIGWINCH) {
            log.warn("Signal {} has no handler, on a device it ends or stops the process. It goes on, LR={}", signum, emulator.getContext().getLRPointer());
        }
        return false;
    }

    /**
     * Sends a signal to the process, for one of its threads: the one that waits for it, else the one that sends it, else
     * another one that does not block it. When all of them do it waits for the first that takes it.
     *
     * @return whether a handler is to run
     */
    public boolean sendToProcess(Task sender, int signum, byte[] info) {
        ThreadDispatcher dispatcher = emulator.getThreadDispatcher();
        Map<SignalOps, Task> threads = new LinkedHashMap<>();
        threads.put(dispatcher.getSignalOps(sender), dispatcher.getTask(sender.getId()));
        for (Task task : dispatcher.getTaskList()) {
            threads.putIfAbsent(dispatcher.getSignalOps(task), task);
        }
        for (Task task : threads.values()) {
            if (getAwaited(task).containsSigNumber(signum)) {
                return send(task, signum, info);
            }
        }
        for (Map.Entry<SignalOps, Task> entry : threads.entrySet()) {
            if (!isBlocked(entry.getKey(), signum)) {
                return send(entry.getValue(), signum, info);
            }
        }
        processPending.add(signum, info);
        return false;
    }

    /**
     * @return the mask of the signals that wait for the thread or for any.
     */
    public long getPendingMask(SignalOps signalOps) {
        return getPending(signalOps).getMask() | processPending.getMask();
    }

    /**
     * @return the siginfo of the first signal of the set that waits for the thread or for any, null without one.
     */
    public byte[] take(SignalOps signalOps, long set) {
        PendingSignals pending = getPending(signalOps);
        for (int signum : new UnixSigSet(getPendingMask(signalOps) & set)) {
            return (pending.containsSigNumber(signum) ? pending : processPending).take(signum);
        }
        return null;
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
        byte[] info;
        while ((info = take(signalOps, ~(sigMaskSet.getMask() | getAwaited(task).getMask()))) != null) {
            handled |= send(task, ByteBuffer.wrap(info).order(ByteOrder.LITTLE_ENDIAN).getInt(), info);
        }
        return handled;
    }

}
