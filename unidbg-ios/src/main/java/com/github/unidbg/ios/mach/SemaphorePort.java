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

    private int calls; // of signalAll

    /**
     * Wakes all who wait, and leaves nothing for anybody who comes later.
     */
    public void signalAll() {
        calls++;
    }

    /**
     * The wait of one thread, from now on.
     */
    public final class Wait {

        private final int firstCall = calls;

        /**
         * @return whether it is over: the semaphore was signaled, or it is gone
         */
        public boolean isOver() {
            return value > 0 || !isActive() || calls != firstCall;
        }

        /**
         * @param emptyResult what to give when it was not signaled
         * @param goneResult  and when it is not there any more
         * @return KERN_SUCCESS when it was
         */
        public int finish(int emptyResult, int goneResult) {
            if (!isActive()) {
                return goneResult;
            }
            if (calls != firstCall) {
                return KERN_SUCCESS;
            }
            if (value > 0) {
                value--;
                return KERN_SUCCESS;
            }
            return emptyResult;
        }
    }

}
