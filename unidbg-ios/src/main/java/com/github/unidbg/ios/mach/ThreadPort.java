package com.github.unidbg.ios.mach;

/**
 * The port that stands for a thread.
 */
public final class ThreadPort extends MachPort {

    private final int tid;
    private String threadName = "";

    /**
     * @param tid 0 for the main thread
     */
    public ThreadPort(int tid) {
        super("thread " + tid);
        this.tid = tid;
    }

    public int getThreadId() {
        return tid;
    }

    /**
     * @return what pthread_setname_np has called the thread
     */
    public String getThreadName() {
        return threadName;
    }

    public void setThreadName(String threadName) {
        this.threadName = threadName;
    }

}
