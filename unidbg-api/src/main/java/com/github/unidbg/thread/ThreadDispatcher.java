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

    RunnableTask getRunningTask();

}
