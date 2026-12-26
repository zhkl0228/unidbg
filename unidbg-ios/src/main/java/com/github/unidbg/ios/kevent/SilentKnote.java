package com.github.unidbg.ios.kevent;

/**
 * EVFILT_MACHPORT, EVFILT_FS and EVFILT_VM, of which nothing is told: no other process sends a message, nothing is mounted,
 * and neither space nor memory runs short.
 */
class SilentKnote extends Knote {

    SilentKnote(KEvent kev) {
        super(kev);
    }

    @Override
    int update(KEvent kev) {
        return 0;
    }

    @Override
    boolean isReady() {
        return false;
    }

    @Override
    void report(KEvent kev) {
        throw new IllegalStateException("filter=" + filter);
    }

}
