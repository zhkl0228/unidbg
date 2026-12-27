package com.github.unidbg.ios.kevent;

/**
 * EVFILT_SIGNAL: the signals for the process, also those that it ignores, but none for a single thread
 */
class SignalKnote extends Knote {

    private int count;

    SignalKnote(KEvent kev) {
        super(kev);
        flags |= EV_CLEAR;
    }

    @Override
    void onSignal(int signum) {
        if (signum == ident) {
            count++;
        }
    }

    @Override
    int update(KEvent kev) {
        return 0;
    }

    @Override
    boolean isReady() {
        return count > 0;
    }

    @Override
    void report(KEvent kev, MessageArea area) {
        kev.fflags = 0;
        kev.data = count;
        count = 0;
    }

}
