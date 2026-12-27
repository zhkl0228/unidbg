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

}
