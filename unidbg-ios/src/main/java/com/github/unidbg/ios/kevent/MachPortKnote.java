package com.github.unidbg.ios.kevent;

import com.github.unidbg.ios.mach.Mach;
import com.github.unidbg.ios.mach.MachMessenger;
import com.github.unidbg.ios.mach.MachPort;
import com.github.unidbg.ios.mach.PortSet;

/**
 * EVFILT_MACHPORT: a message has come for a port of the set. With MACH_RCV_MSG in the fflags the event receives it, into
 * the buffer that the extensions tell of, else it only gives the name of the port.
 */
class MachPortKnote extends Knote {

    private static final int EV_EOF = 0x8000; /* EOF detected */
    private static final int MACH_RCV_TRAILER_MASK = 0xff000000;

    private final MachMessenger messenger;
    private final PortSet set;

    private int options;
    private long[] buffer; // its address and its size

    MachPortKnote(KEvent kev, MachMessenger messenger, PortSet set) {
        super(kev);
        this.messenger = messenger;
        this.set = set;
        update(kev);
    }

    @Override
    int update(KEvent kev) {
        options = kev.fflags & (Mach.MACH_RCV_MSG | Mach.MACH_RCV_LARGE | Mach.MACH_RCV_LARGE_IDENTITY | MACH_RCV_TRAILER_MASK);
        buffer = kev.getExtensions();
        return 0;
    }

    /**
     * @return whether the name still stands for the set
     */
    private boolean isActive() {
        return messenger.getPorts().getSet((int) ident) == set;
    }

    @Override
    boolean isReady() {
        return !isActive() || set.hasMessage();
    }

    @Override
    void report(KEvent kev) {
        kev.fflags = 0;
        kev.data = 0;
        if (!isActive()) {
            flags |= EV_EOF | KQueue.EV_ONESHOT;
            return;
        }
        MachPort port = set.select();
        if ((options & Mach.MACH_RCV_MSG) == 0) {
            kev.data = port.getName();
            return;
        }
        int size = port.getMessageSize();
        kev.fflags = messenger.receive(port, buffer[0], options, (int) buffer[1]);
        if (kev.fflags == Mach.MACH_RCV_TOO_LARGE && (options & Mach.MACH_RCV_LARGE) != 0) {
            buffer = new long[]{buffer[0], size};
            if ((options & Mach.MACH_RCV_LARGE_IDENTITY) != 0) {
                kev.data = port.getName();
            }
        }
        kev.setExtensions(buffer);
    }

}
