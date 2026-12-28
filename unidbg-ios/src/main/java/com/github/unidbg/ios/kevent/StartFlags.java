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
    int WQ_FLAG_THREAD_TSD_BASE_SET = 0x200000; /* TPIDRRO_EL0 has the data of the thread, which libsystem_pthread insists on since iOS 13 */
    int WQ_FLAG_THREAD_WORKLOOP = 0x400000; /* thread is for a workloop */
    int WQ_FLAG_THREAD_COOPERATIVE = 0x1000000; /* thread is one of the few for the tasks of Swift, since iOS 15 */

    /**
     * @return the quality of service in flags that have {@link #WQ_FLAG_THREAD_PRIO_QOS}
     */
    static int getQos(int flags) {
        return flags & 0xffff & ~WQ_FLAG_THREAD_PRIO_QOS;
    }

    static int forQos(int qos, boolean overcommit) {
        return qos | WQ_FLAG_THREAD_PRIO_QOS | (overcommit ? WQ_FLAG_THREAD_OVERCOMMIT : 0);
    }

    /**
     * Before iOS 12 the low bits are a qos_class_t, not the number of the class.
     *
     * @param version of the system that the library is of
     */
    static int forVersion(int flags, int version) {
        if (version >= 13) {
            return flags | WQ_FLAG_THREAD_TSD_BASE_SET;
        }
        if (version == 12 || (flags & WQ_FLAG_THREAD_PRIO_QOS) == 0) {
            return flags;
        }
        int[] classes = {0x05, 0x09, 0x11, 0x15, 0x19, 0x21}; // from QOS_CLASS_MAINTENANCE to QOS_CLASS_USER_INTERACTIVE
        return flags & 0xffff0000 | classes[getQos(flags) - 1];
    }

}
