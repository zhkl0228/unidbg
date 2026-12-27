package com.github.unidbg.ios.kevent;

/**
 * pthread_priority_t: a bit for the quality of service, how much lower the priority is within that, and flags. Libdispatch
 * tells by it which thread is to run a block or to get an event.
 */
public final class Priority {

    private static final int QOS_CLASS_MASK = 0x3f00;
    private static final int QOS_CLASS_SHIFT = 8;
    private static final int RELATIVE_MASK = 0xff;

    static final int EVENT_MANAGER = 0x2000000; /* for the thread of the event manager, which has no quality of service */
    private static final int FALLBACK = 0x4000000;
    private static final int SCHED_PRIORITY = 0x20000000; /* the low bits are a priority of the scheduler */
    private static final int ROOT_QUEUE = SCHED_PRIORITY; /* in a request for threads of iOS 10: it is for a queue of libdispatch itself */
    private static final int OVERCOMMIT = 0x80000000; /* also when all processors are busy */

    static final int QOS_MANAGER = 7; // follows those that there are, from 1 on

    private Priority() {
    }

    /**
     * @return thread_qos_t, 0 for none
     */
    static int getQos(int priority) {
        if ((priority & (EVENT_MANAGER | SCHED_PRIORITY)) != 0) {
            return 0;
        }
        int classes = (priority & QOS_CLASS_MASK) >> QOS_CLASS_SHIFT;
        return classes == 0 ? 0 : Integer.numberOfTrailingZeros(classes) + 1;
    }

    /**
     * @return thread_qos_t of the threads that are requested, 0 for none
     */
    public static int getRequestedQos(int priority) {
        return getQos(priority & ~ROOT_QUEUE);
    }

    public static boolean isOvercommit(int priority) {
        return (priority & OVERCOMMIT) != 0;
    }

    /**
     * @return what the kernel keeps of it, 0 without a quality of service
     */
    static int normalize(int priority) {
        if (getQos(priority) == 0) {
            return 0;
        }
        return priority & (OVERCOMMIT | FALLBACK | QOS_CLASS_MASK | RELATIVE_MASK);
    }

}
