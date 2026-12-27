package com.github.unidbg.ios.kevent;

/**
 * EVFILT_USER, which the guest triggers itself
 */
class UserKnote extends Knote {

    private static final int NOTE_TRIGGER = 0x01000000; /* causes the event to be triggered for output */

    private static final int NOTE_FFLAGSMASK = 0x00ffffff;
    private static final int NOTE_FFCTRLMASK = 0xc0000000; /* what to do with the fflags */
    private static final int NOTE_FFNOP = 0x00000000; /* ignore input fflags */
    private static final int NOTE_FFAND = 0x40000000; /* and fflags */
    private static final int NOTE_FFOR = 0x80000000; /* or fflags */

    private int fflags;
    private long data;
    private boolean triggered;

    UserKnote(KEvent kev) {
        super(kev);
        this.fflags = kev.fflags;
        this.data = kev.data;
        this.triggered = (kev.fflags & NOTE_TRIGGER) != 0;
    }

    @Override
    int update(KEvent kev) {
        triggered |= (kev.fflags & NOTE_TRIGGER) != 0;
        int value = kev.fflags & NOTE_FFLAGSMASK;
        switch (kev.fflags & NOTE_FFCTRLMASK) {
            case NOTE_FFNOP:
                break;
            case NOTE_FFAND:
                fflags &= value;
                break;
            case NOTE_FFOR:
                fflags |= value;
                break;
            default: // NOTE_FFCOPY
                fflags = value;
                break;
        }
        data = kev.data;
        return 0;
    }

    @Override
    boolean isReady() {
        return triggered;
    }

    @Override
    void report(KEvent kev, MessageArea area) {
        kev.fflags = fflags;
        kev.data = data;
        if ((flags & EV_CLEAR) != 0) {
            triggered = false;
        }
    }

}
