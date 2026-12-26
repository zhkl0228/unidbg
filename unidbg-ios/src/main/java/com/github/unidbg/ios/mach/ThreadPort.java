package com.github.unidbg.ios.mach;

/**
 * The port that stands for a thread.
 */
public final class ThreadPort extends MachPort {

    private final int tid;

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

}
