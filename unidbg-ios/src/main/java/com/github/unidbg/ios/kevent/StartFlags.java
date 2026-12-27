package com.github.unidbg.ios.kevent;

/**
 * What start_wqthread is told of the work that a thread is for.
 */
public interface StartFlags {

    int WQ_FLAG_THREAD_PRIO_QOS = 0x4000; /* the low bits are a quality of service */
    int WQ_FLAG_THREAD_OVERCOMMIT = 0x10000; /* thread is with overcommit prio */
    int WQ_FLAG_THREAD_REUSE = 0x20000; /* thread is being reused */
    int WQ_FLAG_THREAD_NEWSPI = 0x40000; /* the call is with new SPIs */
    int WQ_FLAG_THREAD_KEVENT = 0x80000; /* thread is response to kevent req */
    int WQ_FLAG_THREAD_EVENT_MANAGER = 0x100000; /* event manager thread */
    int WQ_FLAG_THREAD_WORKLOOP = 0x400000; /* thread is for a workloop */

    static int forQos(int qos, boolean overcommit) {
        return qos | WQ_FLAG_THREAD_PRIO_QOS | (overcommit ? WQ_FLAG_THREAD_OVERCOMMIT : 0);
    }

    /**
     * Before iOS 12 the low bits are a qos_class_t, not the number of the class.
     */
    static int toOlder(int flags) {
        if ((flags & WQ_FLAG_THREAD_PRIO_QOS) == 0) {
            return flags;
        }
        int[] classes = {0x05, 0x09, 0x11, 0x15, 0x19, 0x21}; // from QOS_CLASS_MAINTENANCE to QOS_CLASS_USER_INTERACTIVE
        return flags & 0xffff0000 | classes[(flags & ~WQ_FLAG_THREAD_PRIO_QOS & 0xffff) - 1];
    }

}
