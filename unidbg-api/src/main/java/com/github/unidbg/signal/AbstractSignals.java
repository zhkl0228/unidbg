package com.github.unidbg.signal;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.GuestFaultException;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadDispatcher;
import com.github.unidbg.thread.Waiter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collection;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The signals of the process: what it does on each, and which of its threads takes one.
 *
 * @param <A> what it does on a signal
 */
public abstract class AbstractSignals<A extends SignalAction> {

    private static final Logger log = LoggerFactory.getLogger(AbstractSignals.class);

    protected final Emulator<?> emulator;
    private final long ignoredByDefault;
    private final long accessSignals;
    private final Map<Integer, A> actions = new HashMap<>();

    /**
     * @param ignoredByDefault the signals that do nothing without a handler
     * @param accessSignals    the signals of an access that faults
     */
    protected AbstractSignals(Emulator<?> emulator, long ignoredByDefault, long accessSignals) {
        this.emulator = emulator;
        this.ignoredByDefault = ignoredByDefault;
        this.accessSignals = accessSignals;
    }

    public static long bit(int signum) {
        return 1L << (signum - 1);
    }

    public final A getAction(int signum) {
        return actions.get(signum);
    }

    /**
     * A signal that waits is gone once it is ignored.
     */
    public final void setAction(int signum, A action) {
        actions.put(signum, action);
        if (action.hasHandler() && (accessSignals & bit(signum)) != 0) {
            emulator.getBackend().enableExactFaults();
        }

        if (isIgnored(signum)) {
            for (Task thread : getThreads()) {
                drop(thread, signum);
            }
        }
    }

    protected final boolean isIgnored(int signum) {
        A action = getAction(signum);
        return action != null && action.isIgnored() ||
                (action == null || !action.hasHandler()) && (ignoredByDefault & bit(signum)) != 0;
    }

    /**
     * Forgets a signal that waits for the thread or for any.
     */
    protected abstract void drop(Task thread, int signum);

    /**
     * @return a copy of what the process does on each signal, for {@link #setActions(Map)}
     */
    public final Map<Integer, A> getActions() {
        return new HashMap<>(actions);
    }

    public final void setActions(Map<Integer, A> actions) {
        this.actions.clear();
        this.actions.putAll(actions);
    }

    /**
     * @return what the thread waits with, or the handler that runs on it, null when it does not
     */
    public static Waiter getWaiter(Task task) {
        List<SignalTask> handlers = task.getSignalTaskList();
        return handlers.isEmpty() ? task.getWaiter() : handlers.get(handlers.size() - 1).getWaiter();
    }

    /**
     * @return the signals that a call of the thread waits for
     */
    protected static SigSet getAwaited(Task task) {
        Waiter waiter = getWaiter(task);
        return waiter instanceof SignalReceiver ? ((SignalReceiver) waiter).getAwaitedSignals() : new UnixSigSet(0);
    }

    /**
     * @return whether the signal has to wait until the thread does not block it any more, or a call of it takes it
     */
    protected final boolean isHeld(Task task, int signum) {
        return getAwaited(task).containsSigNumber(signum) || (getMask(task) & bit(signum)) != 0;
    }

    /**
     * Has a handler run on a thread before that goes on. The thread blocks from now on what it blocks while the handler
     * runs.
     */
    protected final void addHandler(Task task, AbstractSignalTask handler) {
        handler.setReturnMask(getMask(task));
        task.addSignalTask(handler); // a call that waits can have the handler return to another mask
        emulator.getThreadDispatcher().getSignalOps(task).setSigMaskSet(new UnixSigSet(getMask(task) | handler.getHandlerMask()));
    }

    /**
     * @return the signal that the kernel sends a thread for the fault
     */
    public abstract int getSignum(GuestFaultException fault);

    /**
     * @return a task that runs the handler for the signal of a fault
     */
    protected abstract AbstractSignalTask createHandler(int signum, A action, GuestFaultException fault);

    /**
     * @return whether the thread has a handler for the signal of the fault. Without one, and also when the thread blocks the
     * signal, that ends the process.
     */
    public final boolean handles(Task thread, GuestFaultException fault) {
        int signum = getSignum(fault);
        A action = getAction(signum);
        return action != null && action.hasHandler() && (getMask(thread) & bit(signum)) == 0;
    }

    private static final Set<GuestFaultException.Kind> OFTEN = EnumSet.of(GuestFaultException.Kind.SYSCALL, GuestFaultException.Kind.HARDWARE_BREAKPOINT, GuestFaultException.Kind.WATCHPOINT);

    /**
     * Has the thread run its handler for the fault, before the instruction runs again.
     *
     * @return false without a handler
     */
    public final boolean raise(Task thread, GuestFaultException fault) {
        if (!handles(thread, fault)) {
            return false;
        }
        int signum = getSignum(fault);
        AbstractSignalTask handler = createHandler(signum, getAction(signum), fault);
        if (OFTEN.contains(fault.getKind())) {
            log.debug("The guest handles signal {}: {}", signum, fault.getMessage());
        } else {
            log.info("The guest handles signal {} with {}: {}", signum, handler.getHandler(emulator), fault.getMessage());
        }
        addHandler(thread, handler);
        return true;
    }

    /**
     * @return what a handler gets of the code that it interrupts
     */
    protected abstract SignalContext createContext();

    /**
     * @param tid 0 for the main thread
     * @return null without such a thread
     */
    public final Task getThread(int tid) {
        return emulator.getThreadDispatcher().getTask(tid);
    }

    /**
     * @return the main thread first
     */
    public final Collection<Task> getThreads() {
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
        return threads.values();
    }

    /**
     * @return the thread that takes a signal of the process: the main thread, unless it blocks it, else another one that
     * does not or that waits for it. Null when all of them block it.
     */
    protected final Task findReceiver(int signum) {
        for (Task task : getThreads()) {
            if ((getMask(task) & bit(signum)) == 0 || getAwaited(task).containsSigNumber(signum)) {
                return task;
            }
        }
        return null;
    }

    /**
     * @return whether a handler of the signal is to run or has not returned yet
     */
    public final boolean isHandled(int signum) {
        return emulator.getThreadDispatcher().getTaskList().stream().flatMap(task -> task.getSignalTaskList().stream())
                .anyMatch(task -> ((AbstractSignalTask) task).getSignum() == signum);
    }

    /**
     * @return the signals that the thread blocks
     */
    public final long getMask(Task task) {
        SigSet mask = emulator.getThreadDispatcher().getSignalOps(task).getSigMaskSet();
        return mask == null ? 0 : mask.getMask();
    }

    /**
     * Changes the mask of a thread, and sends it the signals that waited for that.
     *
     * @return whether a handler is to run
     */
    public abstract boolean setMask(Task task, long mask);

}
