package com.github.unidbg.ios.kevent;

import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.mach.Mach;
import com.github.unidbg.ios.mach.MachMessenger;
import com.github.unidbg.ios.mach.MachPort;
import com.github.unidbg.ios.mach.MessageSource;

import java.util.Map;

/**
 * EVFILT_MACHPORT: a message has come for the port, or for one of the set. With MACH_RCV_MSG in the fflags the event receives
 * it, into the buffer that the extensions tell of, else it only gives the name of the port.
 */
class MachPortKnote extends Knote {

    private static final int EV_EOF = 0x8000; /* EOF detected */
    private static final int MACH_RCV_TRAILER_MASK = 0xff000000;

    private final MachMessenger messenger;
    private final MessageSource source;

    private int options;
    private long[] ext; // the address of the buffer and its size

    MachPortKnote(KEvent kev, MachMessenger messenger, MessageSource source) {
        super(kev);
        this.messenger = messenger;
        this.source = source;
        update(kev);
    }

    @Override
    int update(KEvent kev) {
        options = kev.fflags & (Mach.MACH_RCV_MSG | Mach.MACH_RCV_LARGE | Mach.MACH_RCV_LARGE_IDENTITY | Mach.MACH_RCV_VOUCHER | MACH_RCV_TRAILER_MASK);
        ext = kev.getExtensions();
        return 0;
    }

    @Override
    boolean isSourceGone(Map<Integer, DarwinFileIO> files) {
        return messenger.getPorts().getSource((int) ident) != source;
    }

    @Override
    boolean isReady() {
        return isSourceGone(null) || source.hasMessage();
    }

    @Override
    void report(KEvent kev, MessageArea area) {
        kev.fflags = 0;
        kev.data = 0;
        if (isSourceGone(null)) {
            flags |= EV_EOF | EventQueue.EV_ONESHOT;
            return;
        }
        MachPort port = source.select();
        if ((options & Mach.MACH_RCV_MSG) == 0) {
            kev.data = port.getName();
            return;
        }
        ext = ext.clone();
        int auxiliarySize = messenger.getAuxiliarySize(port);
        if (area == null) {
            receive(kev, port);
        } else {
            receive(kev, port, area, auxiliarySize);
        }
        kev.setExtensions(ext);
        kev.setAuxiliarySize(auxiliarySize);
    }

    private void receive(KEvent kev, MachPort port) {
        int size = port.getMessageSize();
        kev.fflags = messenger.receive(port, ext[0], options, (int) ext[1]);
        if (kev.fflags == Mach.MACH_RCV_TOO_LARGE && (options & Mach.MACH_RCV_LARGE) != 0) {
            ext[1] = size;
            if ((options & Mach.MACH_RCV_LARGE_IDENTITY) != 0) {
                kev.data = port.getName();
            }
        }
    }

    /**
     * Without a buffer the message goes into the area. One that is too large for that stays where it is.
     */
    private void receive(KEvent kev, MachPort port, MessageArea area, int auxiliarySize) {
        int size = messenger.getReceiveSize(port, options);
        if (ext[1] != 0) {
            receive(kev, port);
        } else if (area.hasRoom(size + auxiliarySize)) {
            ext[0] = area.take(size + auxiliarySize);
            kev.fflags = messenger.receive(port, ext[0], options, size + auxiliarySize);
        } else {
            kev.fflags = Mach.MACH_RCV_TOO_LARGE;
            kev.data = port.getName();
            ext[1] = port.getMessageSize();
        }
        if (kev.fflags == Mach.MACH_MSG_SUCCESS) {
            ext[1] = size;
            ext[2] = 0; // no quality of service comes with it
        }
    }

}
