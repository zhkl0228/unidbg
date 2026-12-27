package com.github.unidbg.ios.kevent;

/**
 * EVFILT_FS, EVFILT_VM and EVFILT_MEMORYSTATUS, of which nothing is told: nothing is mounted, and neither space nor memory runs short.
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
    void report(KEvent kev, MessageArea area) {
        throw new IllegalStateException("filter=" + filter);
    }

}
