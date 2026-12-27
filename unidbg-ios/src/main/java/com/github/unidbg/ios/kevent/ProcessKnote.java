package com.github.unidbg.ios.kevent;

/**
 * EVFILT_PROC: of the process itself this only tells of signals, as it never forks or runs another program, and nobody is
 * left to be told that it exits. Launchd and notifyd do none of these.
 */
class ProcessKnote extends Knote {

    private static final int NOTE_SIGNAL = 0x08000000; /* shared with EVFILT_SIGNAL */

    private final boolean own;
    private int mask;
    private boolean signaled;

    ProcessKnote(KEvent kev, boolean own) {
        super(kev);
        this.own = own;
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

    @Override
    boolean isReady() {
        return signaled;
    }

    @Override
    void report(KEvent kev, MessageArea area) {
        kev.fflags = NOTE_SIGNAL;
        kev.data = 0;
        signaled = false;
    }

}
