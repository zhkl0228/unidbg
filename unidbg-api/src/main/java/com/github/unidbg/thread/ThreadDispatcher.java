package com.github.unidbg.thread;

import com.github.unidbg.signal.SignalOps;
import com.github.unidbg.signal.SignalTask;

import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

public interface ThreadDispatcher extends SignalOps {

    void addThread(ThreadTask task);

    List<Task> getTaskList();

    Number runMainForResult(MainTask main);

    /**
     * Run Java code that the running task called and that calls the guest: what runs meanwhile runs on the thread of the
     * task, or on the other threads, and the task goes on when the Java code returns.
     */
    <V> V callGuest(Supplier<V> call);

    void runThreads(long timeout, TimeUnit unit);

    int getTaskCount();

    boolean sendSignal(int tid, int sig, SignalTask signalTask);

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
     * @return how long the code of the guest has run so far, what it had Java do included, but not the time it waited
     */
    long getRunNanos();

    /**
     * @return how long the thread that a task runs on has run so far
     */
    long getRunNanos(Task task);

}
