package com.github.unidbg.ios.kevent;

import com.github.unidbg.ios.mach.ThreadPort;
import com.sun.jna.Pointer;

/**
 * Events that the kernel has a thread of the work queue come for, one at a time.
 */
public interface ThreadEvents {

    /**
     * @return whether an event has come while no thread takes them
     */
    boolean needsThread();

    /**
     * @return the thread that takes them, null for none
     */
    ThreadPort getThread();

    /**
     * @param thread null for none any more
     */
    void setThread(ThreadPort thread);

    /**
     * @return what start_wqthread is told of them
     */
    int getStartFlags();

    /**
     * @see EventQueue#change
     */
    int change(Pointer changelist, int nchanges, Pointer eventlist, int nevents);

    /**
     * @return how many events the list got
     */
    int getEvents(Pointer eventlist, int nevents, MessageArea area);

}
