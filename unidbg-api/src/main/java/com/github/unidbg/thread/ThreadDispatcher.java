package com.github.unidbg.thread;

import com.github.unidbg.signal.SignalOps;

import java.util.Collection;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Supplier;

public interface ThreadDispatcher extends SignalOps {

    void addThread(ThreadTask task);

    /**
     * @return the tasks of now, also of the threads that have yet to run
     */
    List<Task> getTaskList();

    Number runMainForResult(MainTask main);

    /**
     * Run Java code that the running task called and that calls the guest: what runs meanwhile runs on the thread of the
     * task, or on the other threads, and the task goes on when the Java code returns.
     */
    <V> V callGuest(Supplier<V> call);

    /**
     * @param timeout how long, which gets longer when the code of a {@link #detachMain detached} main thread handles an event then
     */
    void runThreads(long timeout, TimeUnit unit);

    /**
     * Has the call of a function that never returns, as the main function of an app, return 0 once its code waits for the next
     * event. The code stays on the main thread: it goes on in {@link #runThreads}, and what Java calls runs on top of it.
     */
    void detachMain();

    /**
     * Ends the current process, whose threads are gone then. What runs does not go on, and for the first process the call into the
     * guest returns the status.
     */
    void exitProcess(int status);

    /**
     * Ends the current process as a signal does without a handler.
     */
    void killProcess(int signal);

    GuestProcesses getProcesses();

    /**
     * Has the thread that runs make a child of its process, once it leaves its system call with a {@link ThreadContextSwitchException}.
     *
     * @param sharesMemory whether the child has the memory of its parent, and not a copy of it
     * @param waits        whether the thread waits until the child has ended, as with vfork
     * @param onForked     gets the child, which is current then. The memory of the parent is still the one that is loaded, and the
     *                     registers are those of the thread after the call: the child has from the start what this makes of them
     */
    void fork(int pid, boolean sharesMemory, boolean waits, Consumer<GuestProcess> onForked);

    /**
     * Has threads run until each of them waits, now and whenever a call of Java has returned: those of a tool in the process, which
     * shows what it has seen during the call.
     */
    void setBackgroundThreads(Collection<Task> threads);

    /**
     * @return how many there are in all processes
     */
    int getTaskCount();

    /**
     * @param tid the id of a thread, 0 for the main thread.
     * @return the task that runs its code: its own, or the one the Java code it called started. Null without such a thread.
     */
    Task getTask(int tid);

    /**
     * @return where the thread that a task runs on has its signal mask.
     */
    SignalOps getSignalOps(Task task);

    RunnableTask getRunningTask();

    /**
     * Sets how long the code of a thread runs before the other threads get their turn: 100 milliseconds unless set, as
     * with SCHED_RR on Linux. The calls of Java are in one such time together, however short each is. The signal of a timer
     * interrupts it before. Code that is alone, without such a timer, is not interrupted. A store-exclusive fails when its
     * load-exclusive ran in an earlier slice, so that the two, with the hooks they call, have to take less than one.
     *
     * @param time 0 for code to be left only where it waits, or makes a system call once a signal has come
     */
    void setTimeSlice(long time, TimeUnit unit);

    /**
     * The backend runs the code of the running task from now on, up to {@link #endRun()}.
     */
    void beginRun();

    void endRun();

    /**
     * Has the code that runs, if any does, be interrupted for what it was not before: a thread or a timer that it has
     * started.
     */
    void limitRun();

    /**
     * @return how long the code of the guest has run so far, what it had Java do included, but not the time it waited
     */
    long getRunNanos();

    /**
     * @param task null for the main thread while Java calls nothing
     * @return how long the thread that the task runs on has run so far
     */
    long getRunNanos(Task task);

}
