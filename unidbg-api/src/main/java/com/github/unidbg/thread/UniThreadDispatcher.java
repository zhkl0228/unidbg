package com.github.unidbg.thread;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.EndedCall;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.signal.AbstractSignals;
import com.github.unidbg.signal.AlternateStack;
import com.github.unidbg.signal.SigSet;
import com.github.unidbg.signal.SignalOps;
import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.signal.UnixSigSet;
import com.github.unidbg.spi.SyscallHandler;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.StringJoiner;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Runs one thread at a time: until its code waits, or its time slice ends, see {@link #setTimeSlice(long, TimeUnit)}. The tasks are
 * those of the current process, see {@link GuestProcesses}.
 */
public class UniThreadDispatcher implements ThreadDispatcher {

    private static final Logger log = LoggerFactory.getLogger(UniThreadDispatcher.class);

    private final List<Task> taskList = new ArrayList<>();
    private final AbstractEmulator<?> emulator;

    private final RunLimiter runLimiter;
    private final GuestProcesses processes;

    public UniThreadDispatcher(AbstractEmulator<?> emulator) {
        this.emulator = emulator;
        this.processes = new GuestProcesses(emulator, this);
        this.runLimiter = new RunLimiter(emulator.getBackend(), emulator::isDebugging);
    }

    @Override
    public GuestProcesses getProcesses() {
        return processes;
    }

    private long timeSliceNanos = TimeUnit.MILLISECONDS.toNanos(100);

    @Override
    public void setTimeSlice(long time, TimeUnit unit) {
        if (time < 0) {
            throw new IllegalArgumentException("Invalid time slice: " + time);
        }
        timeSliceNanos = unit.toNanos(time);
        limitRun();
    }

    @Override
    public void beginRun() {
        runLimiter.begin(getRunLimit());
    }

    @Override
    public void endRun() {
        runLimiter.end();
    }

    @Override
    public void limitRun() {
        runLimiter.limit(getRunLimit());
    }

    private long getRunLimit() {
        SyscallHandler<?> syscallHandler = emulator.getSyscallHandler();
        if (timeSliceNanos == 0) {
            return RunLimiter.UNLIMITED;
        }
        long nextSignal = syscallHandler.getNextSignalNanos();
        if (nextSignal >= 0) {
            return Math.min(nextSignal, timeSliceNanos);
        }
        int others = getTaskCount() - waitingTasks.size() - 1;
        return others > 0 || callWaits ? timeSliceNanos : RunLimiter.UNLIMITED;
    }

    private final List<ThreadTask> threadTaskList = new ArrayList<>();

    @Override
    public void addThread(ThreadTask task) {
        if (dispatchedTask != null) {
            SigSet mask = getSignalOps(dispatchedTask).getSigMaskSet();
            if (mask != null) { // a thread starts with the mask of the one that creates it
                task.setSigMaskSet(new UnixSigSet(mask.getMask()));
            }
        }
        threadTaskList.add(task);
        limitRun();
    }

    @Override
    public List<Task> getTaskList() {
        List<Task> list = new ArrayList<>(taskList);
        list.addAll(threadTaskList);
        return list;
    }

    @Override
    public Task getTask(int tid) {
        for (Task task : getTaskList()) {
            Task thread = getThread(task);
            if (!task.isFinish() && (tid == thread.getId() || (tid == 0 && thread.isMainThread()))) {
                return task;
            }
        }
        return null;
    }

    @Override
    public SignalOps getSignalOps(Task task) {
        Task thread = getThread(task);
        return thread.isMainThread() ? this : thread;
    }

    private RunnableTask runningTask;

    @Override
    public RunnableTask getRunningTask() {
        return runningTask;
    }

    /**
     * The task that runs, which is not its signal handler, or null.
     */
    private Task dispatchedTask;

    /**
     * The tasks that wait for Java code that calls the guest.
     */
    private final Set<Task> waitingTasks = new HashSet<>();

    /**
     * The task whose thread a main task runs on, for those that Java code called by another task started.
     */
    private final Map<Task, Task> threads = new HashMap<>();

    /**
     * The results of main tasks that ended while a later one ran, which are of an earlier runMainForResult.
     */
    private final Map<Task, Number> results = new HashMap<>();

    private Task getThread(Task task) {
        return threads.getOrDefault(task, task);
    }

    @Override
    public <V> V callGuest(Supplier<V> call) {
        Task task = dispatchedTask;
        RunnableTask running = runningTask;
        waitingTasks.add(task);
        try {
            return call.get();
        } finally {
            waitingTasks.remove(task);
            setRunning(task, running);
        }
    }

    /**
     * How often a task was set running.
     */
    private long runs;

    private static final long SPIN_NANOS = TimeUnit.MILLISECONDS.toNanos(1);

    /**
     * Does not keep the processor busy while all tasks wait, once that takes longer than a moment, and does not flood the log,
     * which has a line for each task that waits.
     */
    private static void idle(long idleNanos) {
        try {
            if (log.isDebugEnabled()) {
                TimeUnit.SECONDS.sleep(1);
            } else if (idleNanos < SPIN_NANOS) {
                Thread.yield();
            } else {
                TimeUnit.MILLISECONDS.sleep(1);
            }
        } catch (InterruptedException e) {
            throw new IllegalStateException("Interrupted while all tasks wait", e);
        }
    }

    private static final long LONG_WAIT_NANOS = TimeUnit.SECONDS.toNanos(10);

    /**
     * Threads that wait for each other look like a call that takes long.
     */
    private void warnOfLongWait() {
        StringJoiner tasks = new StringJoiner(", ");
        for (Task task : taskList) {
            Waiter waiter = task.getWaiter();
            tasks.add(task + (task.getSuspensions() > 0 ? " is suspended" : waiter == null ? " waits" : " waits with " + waiter.getClass().getName()));
        }
        log.warn("No thread has run for {} seconds. If they wait for each other, the function that Java has called never returns: {}", TimeUnit.NANOSECONDS.toSeconds(LONG_WAIT_NANOS), tasks);
    }

    /**
     * The task whose time runs, null while all of them wait.
     */
    private Task timedTask;
    private long timedSince;
    private long runNanos;
    private long mainThreadRunNanos;
    private long mainThreadTurnNanos; // since the other threads had their turn

    /**
     * Adds the time since the last call to that of the task that has run.
     *
     * @param next the task that runs from now on, or null
     */
    private void countRunTime(Task next) {
        long now = System.nanoTime();
        if (timedTask != null) {
            long nanos = now - timedSince;
            runNanos += nanos;
            Task thread = getThread(timedTask);
            if (thread.isMainThread()) {
                mainThreadRunNanos += nanos;
                mainThreadTurnNanos += nanos;
            } else {
                ((ThreadTask) thread).addRunNanos(nanos);
            }
        }
        timedTask = next;
        timedSince = now;
    }

    @Override
    public long getRunNanos() {
        countRunTime(timedTask);
        return runNanos;
    }

    @Override
    public long getRunNanos(Task task) {
        countRunTime(timedTask);
        Task thread = getThread(task);
        return thread == null || thread.isMainThread() ? mainThreadRunNanos : ((ThreadTask) thread).getRunNanos();
    }

    private void setRunning(Task task, RunnableTask running) {
        countRunTime(task);
        this.runs++;
        this.dispatchedTask = task;
        this.runningTask = running;
        emulator.set(Task.TASK_KEY, task == null ? null : getThread(task));
    }

    @Override
    public Number runMainForResult(MainTask main) {
        Task caller = emulator.get(Task.TASK_KEY);
        if (caller != null) {
            threads.put(main, caller);
        }

        log.debug("runMainForResult main={}", main);

        Memory memory = emulator.getMemory();
        long sp = memory.getStackPoint();
        Task below = null;
        if (caller == null) {
            below = detachedTask;
            detaching = false;
        }
        if (below != null) {
            waitingTasks.add(below);
        }
        Number ret;
        try {
            ret = run(main, 0, null);
        } finally {
            threads.remove(main);
            waitingTasks.remove(below);
            memory.setStackPoint(sp);
        }
        if (below != null && processes.getCurrent().exit != null) {
            remove(below);
        }
        if (main == detachedTask) {
            detachedStackPoint = sp;
        }
        limitStack();
        for (Task task : new ArrayList<>(taskList)) {
            if (task.isFinish()) {
                remove(task);
            }
        }
        if (caller == null && processes.getCurrent().exit == null) {
            runBackgroundThreads();
        }
        return ret;
    }

    private static final long BACKGROUND_NANOS = TimeUnit.SECONDS.toNanos(1); // for those that never wait

    private final Set<Task> backgroundThreads = new HashSet<>();

    @Override
    public void setBackgroundThreads(Collection<Task> threads) {
        backgroundThreads.clear();
        backgroundThreads.addAll(threads);
        runBackgroundThreads();
    }

    private boolean isBackgroundReady() {
        return backgroundThreads.stream().anyMatch(task -> taskList.contains(task) && task.getSuspensions() == 0 && task.canDispatch());
    }

    /**
     * To call when nothing runs.
     */
    private void runBackgroundThreads() {
        if (!isBackgroundReady()) {
            return;
        }
        Set<Task> others = new HashSet<>(taskList);
        others.removeAll(backgroundThreads);
        others.removeAll(waitingTasks);
        waitingTasks.addAll(others);
        Backend backend = emulator.getBackend();
        long context = backend.context_alloc();
        backend.context_save(context);
        try {
            long start = System.nanoTime();
            do {
                runTasks(null);
            } while (isBackgroundReady() && System.nanoTime() - start < BACKGROUND_NANOS);
        } finally {
            setRunning(null, null);
            backend.context_restore(context); // with the result of the call
            backend.context_free(context);
            waitingTasks.removeAll(others);
        }
    }

    /**
     * Another thread may get the memory of one that has ended.
     */
    private static void endWait(Waiter waiter) {
        if (waiter != null) {
            waiter.onThreadEnd();
        }
    }

    private void remove(Task task) {
        log.debug("Finish task={}", task);
        if (task instanceof ForkedTask) {
            processes.getCurrent().status = ((ForkedTask) task).getExitStatus();
        }
        endWait(task.getWaiter());
        task.destroy(emulator);
        taskList.remove(task);
        if (!task.getSignalTaskList().isEmpty()) { // which do not return, and the main thread goes on with what is called next
            getSignalOps(task).setSigMaskSet(new UnixSigSet(task.getSignalTaskList().get(0).getReturnMask()));
        }
        for (SignalTask signalTask : task.getSignalTaskList()) {
            endWait(signalTask.getWaiter());
            signalTask.destroy(emulator);
            task.removeSignalTask(signalTask);
        }
    }

    @Override
    public void runThreads(long timeout, TimeUnit unit) {
        if (timeout <= 0 || unit == null) {
            throw new IllegalArgumentException("Invalid timeout.");
        }
        emulator.callGuest(() -> {
            Backend backend = emulator.getBackend();
            long context = backend.context_alloc();
            backend.context_save(context);
            try {
                run(null, timeout, unit);
                limitStack();
            } finally {
                backend.context_restore(context); // what Java calls next runs on the main thread, not on the one that was the last to run
                backend.context_free(context);
            }
            return null;
        });
    }

    /**
     * The task of the main thread whose call has returned while its code waits, null without one.
     */
    private MainTask detachedTask;
    private long detachedStackPoint; // before its call
    private boolean detaching;

    /**
     * How long the code of the main thread may take in the end to handle an event.
     */
    private static final long MAX_EVENT_MILLIS = TimeUnit.SECONDS.toMillis(10);

    @Override
    public void detachMain() {
        detaching = true;
    }

    /**
     * What Java calls runs on the main thread, so it must not come in the middle of the code of the detached task.
     */
    private static boolean isBetweenEvents(Task task) {
        Waiter waiter = task.getWaiter();
        return waiter != null && waiter.isEventLoop() && task.getSignalTaskList().isEmpty();
    }

    /**
     * @param late for how long the time has been up
     */
    private boolean canEnd(long late) {
        if (late < 0) {
            return false;
        }
        if (detachedTask == null || waitingTasks.contains(detachedTask) || !taskList.contains(detachedTask) || isBetweenEvents(detachedTask)) {
            return true;
        }
        if (late < MAX_EVENT_MILLIS) {
            return false;
        }
        log.warn("The main thread is still busy, what is called now runs in the middle of its code: {}", detachedTask);
        return true;
    }

    /**
     * Has what Java calls next use the stack below that of the detached task, or all of it again when that has ended.
     */
    private void limitStack() {
        if (detachedTask == null) {
            return;
        }
        if (taskList.contains(detachedTask)) {
            emulator.getMemory().setStackPoint(AbstractEmulator.getStackPointBelow(detachedTask.getStackPointer().peer));
        } else {
            emulator.getMemory().setStackPoint(detachedStackPoint);
            results.remove(detachedTask);
            detachedTask = null;
        }
    }

    /**
     * Runs the signal handlers of a task, also while a call of it waits.
     *
     * @return whether they all returned, the code they interrupt must not go on before
     */
    private boolean runSignalHandlers(Task task) {
        while (task.isContextSaved()) {
            List<SignalTask> signalTasks = task.getSignalTaskList();
            if (signalTasks.isEmpty()) {
                return true;
            }
            SignalTask signalTask = signalTasks.get(signalTasks.size() - 1); // it interrupted the ones before
            if (!signalTask.canDispatch()) {
                log.debug("Skip call handler signalTask={}", signalTask);
                return false;
            }
            setRunning(task, task);
            task.restoreContext(emulator);
            long interrupted = emulator.getContext().getStackPointer().peer;
            RunnableTask code = getInterruptedCode(task, signalTask);
            if (code != task) {
                code.restoreContext(emulator);
            }
            log.debug("Start run signalTask={}", signalTask);
            try {
                this.runningTask = signalTask;
                Number ret = signalTask.callHandler(emulator);
                countRunTime(null);
                if (processes.getCurrent().exit != null) {
                    return false;
                }
                log.debug("End run signalTask={}, ret={}", signalTask, ret);
                if (isFailed(ret)) { // also with a fault whose signal it blocks, where the code would only fault again
                    finish(task, ret);
                    return false;
                }
                RunnableTask left = getInterruptedTask(task, signalTask, interrupted);
                if (left != null) {
                    leaveHandler(task, signalTask, left);
                    if (ret == null) {
                        saveContext(left);
                    } else if (left == task) {
                        finish(task, ret);
                        return false;
                    } else {
                        ((SignalTask) left).onReturn(emulator, getInterruptedCode(task, (SignalTask) left));
                        finish(task, (SignalTask) left, ret);
                    }
                    if (task.isFinish()) {
                        return false;
                    }
                    continue;
                }
                if (ret == null) {
                    saveContext(signalTask);
                    return false;
                }
                signalTask.onReturn(emulator, code);
                finish(task, signalTask, ret);
            } catch (PopContextException e) {
                this.runningTask.popContext(emulator);
                return false;
            } catch (BackendException e) { // it cannot run, which a kernel ends the process for
                finish(task, emulator.fail(e));
                return false;
            }
        }
        return true;
    }

    /**
     * @return the task whose code goes on after the handler: of the handler that ran when the signal came, if any
     */
    private static RunnableTask getInterruptedCode(Task task, SignalTask signalTask) {
        RunnableTask code = task;
        for (SignalTask former : task.getSignalTaskList()) {
            if (former == signalTask) {
                break;
            }
            if (former.isContextSaved()) { // else it has yet to run, after this one
                code = former;
            }
        }
        return code;
    }

    /**
     * A handler may jump to the code it interrupted, with siglongjmp, and never return.
     *
     * @param interrupted the stack pointer of the task when the signal came: the code that is left to jump to is above
     * @return the task whose code it runs since, null when it is still that of the handler
     */
    private RunnableTask getInterruptedTask(Task task, SignalTask signalTask, long interrupted) {
        long sp = emulator.getContext().getStackPointer().peer;
        if (signalTask.isOnStack(sp)) {
            return null;
        }
        List<SignalTask> signalTasks = task.getSignalTaskList();
        Collections.reverse(signalTasks); // the last on a stack is the lowest
        for (SignalTask former : signalTasks) {
            if (former.isOnStack(sp)) {
                return former;
            }
        }
        return sp >= interrupted ? task : null;
    }

    /**
     * Has the task whose code a handler jumped to go on where the handler is, which is none any more, nor are those it
     * interrupted in between.
     */
    private void leaveHandler(Task task, SignalTask signalTask, RunnableTask left) {
        left.setWaiter(emulator, signalTask.getWaiter());
        boolean later = true; // those that came since then are still to run
        List<SignalTask> signalTasks = task.getSignalTaskList();
        Collections.reverse(signalTasks);
        for (SignalTask former : signalTasks) {
            if (former == left) {
                break;
            }
            if (former == signalTask) {
                later = false;
            }
            if (!later) {
                former.destroy(emulator);
                task.removeSignalTask(former);
            }
        }
    }

    private void finish(Task task, SignalTask signalTask, Number ret) {
        signalTask.setResult(emulator, ret);
        signalTask.destroy(emulator);
        task.removeSignalTask(signalTask);
    }

    private static boolean isFailed(Number ret) {
        return ret instanceof EndedCall && ((EndedCall) ret).getCause() != null;
    }

    private void finish(Task task, Number ret) {
        task.setResult(emulator, ret);
        remove(task);
        if (processes.getCurrent().exit != null) { // which has stopped the code
            return;
        }
        boolean fails = isFailed(ret);
        if (processes.isChild() && (fails || task instanceof ForkedTask)) { // what fails ends the process there, as a kernel does
            if (!fails) {
                log.warn("A child returns to Java, which goes on for its parent only: {} ends, result={}", processes.getCurrent(), ret);
            }
            processes.getCurrent().exit = fails ? (EndedCall) ret : EndedCall.exited(0);
        } else if (task.isMainThread()) {
            results.put(task, ret);
        }
    }

    /**
     * What makes a child of the thread that runs, once its registers are saved. Null while no fork waits for that.
     */
    private Runnable fork;

    private void saveContext(RunnableTask task) {
        task.saveContext(emulator);
        if (fork != null) {
            Runnable fork = this.fork;
            this.fork = null;
            fork.run();
        }
    }

    @Override
    public void fork(int pid, boolean sharesMemory, boolean waits, Consumer<GuestProcess> onForked) {
        Task forking = dispatchedTask;
        SignalOps signalOps = getSignalOps(forking);
        this.fork = () -> processes.start(pid, sharesMemory, child -> {
            ForkedTask task = new ForkedTask(pid, emulator.getReturnAddress(), getThread(forking));
            if (waits) {
                forking.suspend();
                child.onEnd = forking::resume;
            }
            mainThreadAlternateStack = signalOps.getAlternateStack();
            mainThreadSigMaskSet = signalOps.getSigMaskSet() == null ? null : new UnixSigSet(signalOps.getSigMaskSet().getMask());
            mainThreadSigPendingSet = null;
            runNanos = mainThreadRunNanos = 0;
            taskList.clear();
            taskList.add(task);
            threadTaskList.clear();
            onForked.accept(child);
            task.saveContext(emulator);
        });
    }

    /**
     * @return gives the dispatcher back what it has of the current process now
     */
    Runnable saveProcess() {
        countRunTime(null);
        List<Task> tasks = new ArrayList<>(taskList);
        List<ThreadTask> threads = new ArrayList<>(threadTaskList);
        SigSet mask = mainThreadSigMaskSet, pending = mainThreadSigPendingSet;
        AlternateStack alternateStack = mainThreadAlternateStack;
        long nanos = runNanos, mainThreadNanos = mainThreadRunNanos;
        return () -> {
            taskList.clear();
            taskList.addAll(tasks);
            threadTaskList.clear();
            threadTaskList.addAll(threads);
            mainThreadSigMaskSet = mask;
            mainThreadSigPendingSet = pending;
            mainThreadAlternateStack = alternateStack;
            runNanos = nanos;
            mainThreadRunNanos = mainThreadNanos;
        };
    }

    /**
     * The registers of the main thread, when another thread ran after it, are those that the next call of Java needs.
     */
    private void restore(MainTask main) {
        if (main != null && main.isContextSaved()) {
            main.restoreContext(emulator);
        }
    }

    @Override
    public void exitProcess(int status) {
        endProcess(EndedCall.exited(status));
    }

    @Override
    public void killProcess(int signal) {
        processes.getCurrent().signal = signal;
        endProcess(EndedCall.failed(new IllegalStateException("Signal " + signal + " ends " + processes.getCurrent())));
    }

    private void endProcess(EndedCall exit) {
        processes.getCurrent().exit = exit;
        if (emulator.isRunning()) {
            emulator.getBackend().emu_stop();
        }
    }

    /**
     * Only the code that called Java, if this runs what that calls, goes on once Java returns.
     */
    private void removeTasks(MainTask main) {
        restore(main);
        taskList.addAll(threadTaskList);
        threadTaskList.clear();
        for (Task task : new ArrayList<>(taskList)) {
            if (!waitingTasks.contains(task)) {
                remove(task);
            }
        }
    }

    /**
     * @return whether a thread of the current process may have something to do, without the memory of the process
     */
    private boolean mayRun() {
        GuestProcess process = processes.getCurrent();
        return process.ready || process.hasEvents() || !threadTaskList.isEmpty() || emulator.getSyscallHandler().getNextSignalNanos() == 0 ||
                isAnyReady(Waiter::mayDispatch);
    }

    /**
     * @param ready asked for the waiter of a thread
     */
    private boolean isAnyReady(Predicate<Waiter> ready) {
        for (Task task : taskList) {
            if (!waitingTasks.contains(task) && task.getSuspensions() == 0) {
                Waiter waiter = AbstractSignals.getWaiter(task);
                if (waiter == null || ready.test(waiter)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * To call with the memory of the current process still loaded, once its threads had their turn.
     */
    private void leaveProcess() {
        addNewThreads();
        processes.getCurrent().ready = isAnyReady(Waiter::canDispatch); // for a word in the memory that has changed
    }

    /**
     * Runs each task of the current process once that can run.
     *
     * @param main the task to return the result of, or null
     * @return null while there is none
     */
    private Number runTasks(MainTask main) {
        GuestProcess process = processes.getCurrent();
        process.runEvents();
        emulator.getSyscallHandler().onDispatch(emulator);
        if (process.exit != null) {
            removeTasks(main);
            return process.exit;
        }
        for (Task task : new ArrayList<>(taskList)) { // a run that Java code of a task starts changes the list
            if (waitingTasks.contains(task) || !taskList.contains(task)) {
                continue;
            }
            if (task.isFinish()) {
                remove(task);
                continue;
            }
            if (task.getSuspensions() > 0) {
                continue;
            }
            boolean interrupted = !runSignalHandlers(task);
            if (process.exit != null) {
                removeTasks(main);
                return process.exit;
            }
            if (interrupted) {
                if (results.containsKey(main)) { // a handler left for the rest of its code
                    return results.remove(main);
                }
                continue;
            }
            if (task.canDispatch()) {
                log.debug("Start dispatch task={}", task);
                setRunning(task, task);

                try {
                    Number ret = task.dispatch(emulator);
                    countRunTime(null);
                    log.debug("End dispatch task={}, ret={}", task, ret);
                    if (ret != null) {
                        finish(task, ret);
                    } else {
                        saveContext(task);
                    }
                } catch(PopContextException e) {
                    this.runningTask.popContext(emulator);
                }
                if (process.exit != null) {
                    removeTasks(main);
                    return process.exit;
                }
                if (results.containsKey(main)) {
                    return results.remove(main);
                }
            } else {
                if (log.isTraceEnabled() && task.isContextSaved()) {
                    task.restoreContext(emulator);
                    log.trace("Skip dispatch task={}", task);
                    emulator.getUnwinder().unwind();
                } else {
                    log.debug("Skip dispatch task={}", task);
                }
            }
        }
        mainThreadTurnNanos = 0;
        return null;
    }

    private void addNewThreads() {
        Collections.reverse(threadTaskList);
        for (Iterator<ThreadTask> iterator = threadTaskList.iterator(); iterator.hasNext(); ) {
            taskList.add(0, iterator.next());
            iterator.remove();
        }
    }

    /**
     * Gives all processes their turn but the current one.
     */
    private void runOtherProcesses() {
        GuestProcess process = processes.getCurrent();
        for (GuestProcess other : processes.getRunning()) {
            if (other == process || other.isEnded()) {
                continue;
            }
            processes.enter(other);
            if (mayRun()) {
                processes.loadMemory();
                runTasks(null);
                leaveProcess();
            }
            if (processes.isChild()) {
                if (taskList.isEmpty() && other.exit == null) { // the last thread has ended without the others
                    other.exit = EndedCall.exited(other.getStatus());
                }
                if (other.exit != null && taskList.isEmpty()) { // else what Java has called in it has yet to return
                    processes.end();
                }
            }
        }
        processes.enter(process);
    }

    /**
     * Whether a call of Java waits for the other threads to have their turn.
     */
    private boolean callWaits;

    /**
     * Gives the other threads their turn when the time slice of the main thread is up, before it runs what Java calls next. All
     * calls are in the same slice: each can end long before that is up, and the threads would never run.
     *
     * @return what ends the call, when one of them has ended the process, or null
     */
    private Number runOtherThreads() {
        countRunTime(timedTask);
        if (timeSliceNanos == 0 || mainThreadTurnNanos < timeSliceNanos) {
            return null;
        }
        GuestProcess process = processes.getCurrent();
        Backend backend = emulator.getBackend();
        long context = backend.context_alloc();
        backend.context_save(context);
        callWaits = true;
        try {
            addNewThreads();
            Number ret = runTasks(null);
            if (ret == null && !processes.isAlone()) {
                leaveProcess();
                runOtherProcesses();
                if (process.exit != null) { // in a run that Java code of another process started
                    removeTasks(null);
                    ret = process.exit;
                }
            }
            return ret;
        } finally {
            callWaits = false;
            backend.context_restore(context);
            backend.context_free(context);
        }
    }

    /**
     * @param main the task to return the result of, null to run until the timeout.
     */
    private Number run(MainTask main, long timeout, TimeUnit unit) {
        Task caller = dispatchedTask;
        RunnableTask callerRunning = runningTask;
        GuestProcess process = processes.getCurrent();
        if (!processes.isChild()) {
            process.exit = null; // Java goes on with it, also after an exit
        } else if (process.exit != null) {
            return process.exit;
        }
        try {
            long start = System.currentTimeMillis();
            long lastRuns = runs;
            long lastRunNanos = System.nanoTime();
            boolean longWaitTold = main == null; // then the caller has set a limit, or wants all of the threads to end
            if (main != null) {
                Number ret = runOtherThreads();
                if (ret != null) {
                    return ret;
                }
                taskList.add(0, main);
            }
            while (true) {
                if (taskList.isEmpty() && (main != null || processes.isAlone())) {
                    return null; // the last thread ended in an earlier run
                }
                if (processes.isAlone() || mayRun()) {
                    processes.loadMemory();
                    Number ret = runTasks(main);
                    if (ret != null) {
                        return ret;
                    }

                    if (detaching && main != null && !threads.containsKey(main) && isBetweenEvents(main) && !main.canDispatch()) {
                        detaching = false;
                        detachedTask = main;
                        restore(main);
                        return 0;
                    }

                    if (processes.isAlone()) {
                        addNewThreads();
                    } else {
                        leaveProcess();
                    }
                }

                if (timeout > 0 && unit != null && canEnd(System.currentTimeMillis() - start - unit.toMillis(timeout))) {
                    return null;
                }
                if (taskList.isEmpty() && (main != null || processes.isAlone())) {
                    return null;
                }

                if (!processes.isAlone()) {
                    runOtherProcesses();
                    if (process.exit != null) { // in a run that Java code of another process started
                        removeTasks(main);
                        return process.exit;
                    }
                    if (results.containsKey(main)) {
                        return results.remove(main);
                    }
                }

                if (runs == lastRuns) {
                    long idleNanos = System.nanoTime() - lastRunNanos;
                    if (!longWaitTold && idleNanos > LONG_WAIT_NANOS) {
                        longWaitTold = true;
                        warnOfLongWait();
                    }
                    idle(idleNanos);
                } else {
                    lastRuns = runs;
                    lastRunNanos = System.nanoTime();
                }
            }
        } finally {
            processes.enter(process);
            processes.loadMemory();
            setRunning(caller, callerRunning);
        }
    }

    @Override
    public int getTaskCount() {
        return taskList.size() + threadTaskList.size() + processes.getOtherTasks().size();
    }

    private SigSet mainThreadSigMaskSet;
    private SigSet mainThreadSigPendingSet;

    @Override
    public SigSet getSigMaskSet() {
        return mainThreadSigMaskSet;
    }

    @Override
    public void setSigMaskSet(SigSet sigMaskSet) {
        this.mainThreadSigMaskSet = sigMaskSet;
    }

    @Override
    public SigSet getSigPendingSet() {
        return mainThreadSigPendingSet;
    }

    private AlternateStack mainThreadAlternateStack;

    @Override
    public AlternateStack getAlternateStack() {
        return mainThreadAlternateStack;
    }

    @Override
    public void setAlternateStack(AlternateStack alternateStack) {
        this.mainThreadAlternateStack = alternateStack;
    }

    @Override
    public void setSigPendingSet(SigSet sigPendingSet) {
        this.mainThreadSigPendingSet = sigPendingSet;
    }
}
