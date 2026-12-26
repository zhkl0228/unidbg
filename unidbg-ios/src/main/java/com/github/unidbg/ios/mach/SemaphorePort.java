package com.github.unidbg.ios.mach;

/**
 * A semaphore of semaphore_create, and the port that stands for it.
 */
public final class SemaphorePort extends MachPort {

    private int value; // how often it can be taken without a wait

    public SemaphorePort(int value) {
        super("semaphore");
        this.value = value;
    }

    public void signal() {
        value++;
    }

    /**
     * @return whether a wait for it is over: it was signaled, or it is gone
     */
    public boolean isReady() {
        return value > 0 || !isActive();
    }

    /**
     * @param emptyResult what to give when it was not signaled
     * @param goneResult  and when it is not there any more
     * @return KERN_SUCCESS when it was
     */
    public int take(int emptyResult, int goneResult) {
        if (!isActive()) {
            return goneResult;
        }
        if (value > 0) {
            value--;
            return KERN_SUCCESS;
        }
        return emptyResult;
    }

}
