package com.github.unidbg.ios.kevent;

import com.github.unidbg.thread.GuestProcess;

/**
 * EVFILT_PROC: tells of the signals of the process itself, of the children that a process of the guest makes, and of its end. None
 * runs another program. Launchd and notifyd do none of these.
 */
class ProcessKnote extends Knote {

    private static final int NOTE_FORK = 0x40000000; /* process forked */
    private static final int NOTE_SIGNAL = 0x08000000; /* shared with EVFILT_SIGNAL */

    private static final int EV_EOF = 0x8000; /* EOF detected */

    private final GuestProcess process;
    private final boolean own;
    private int mask;
    private boolean signaled;
    private int forks; // the children that it has been told of

    /**
     * @param process null for one that is none of the guest
     * @param own     whether it is the one that has the queue
     */
    ProcessKnote(KEvent kev, GuestProcess process, boolean own) {
        super(kev);
        this.process = process;
        this.own = own;
        this.forks = process == null ? 0 : process.getForks();
        this.mask = kev.fflags;
        this.flags |= EV_CLEAR;
    }

    @Override
    void onSignal(int signum) {
        signaled |= own && (mask & NOTE_SIGNAL) != 0;
    }

    @Override
    int update(KEvent kev) {
        mask = kev.fflags;
        return 0;
    }

    private boolean hasForked() {
        return (mask & NOTE_FORK) != 0 && process != null && process.getForks() != forks;
    }

    private boolean hasEnded() {
        return (mask & EventQueue.NOTE_EXIT) != 0 && process != null && process.isEnded();
    }

    @Override
    boolean isReady() {
        return signaled || hasForked() || hasEnded();
    }

    @Override
    void report(KEvent kev, MessageArea area) {
        boolean ended = hasEnded(), tellsStatus = ended && (mask & EventQueue.NOTE_EXITSTATUS) != 0;
        kev.fflags = (signaled ? NOTE_SIGNAL : 0) | (hasForked() ? NOTE_FORK : 0) | (ended ? EventQueue.NOTE_EXIT : 0) | (tellsStatus ? EventQueue.NOTE_EXITSTATUS : 0);
        kev.data = tellsStatus ? process.getWaitStatus() : 0;
        if (ended) {
            flags |= EV_EOF | EventQueue.EV_ONESHOT;
        }
        signaled = false;
        forks = process == null ? 0 : process.getForks();
    }

}
