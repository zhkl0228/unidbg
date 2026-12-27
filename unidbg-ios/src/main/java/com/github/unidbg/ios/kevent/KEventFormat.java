package com.github.unidbg.ios.kevent;

import com.sun.jna.Pointer;

import java.util.function.Function;

/**
 * The struct that a call has its events in.
 */
public enum KEventFormat {

    KEVENT(32, KEvent::new), // of kevent
    KEVENT64(48, KEvent64::new), // of kevent64
    KEVENT_QOS(72, KEventQos::new); // of kevent_qos and kevent_id, which iOS 7 has not

    final int size;
    private final Function<Pointer, KEvent> constructor;

    KEventFormat(int size, Function<Pointer, KEvent> constructor) {
        this.size = size;
        this.constructor = constructor;
    }

    /**
     * Gives the guest a change back that had no success.
     */
    public void copyError(Pointer change, Pointer event, int errno) {
        KEvent kev = getEvent(change, 0);
        kev.unpack();
        KEvent error = getEvent(event, 0);
        error.set(kev);
        error.flags |= EventQueue.EV_ERROR;
        error.data = errno;
        error.pack();
    }

    KEvent getEvent(Pointer list, int index) {
        return constructor.apply(getPointer(list, index));
    }

    public Pointer getPointer(Pointer list, int index) {
        return list.share((long) index * size);
    }

}
