package com.github.unidbg.ios.kevent;

import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.DarwinErrno;
import com.github.unidbg.ios.file.InetSocketIO;
import com.github.unidbg.ios.file.SocketIO;
import com.github.unidbg.unix.UnixEmulator;

import java.util.Arrays;
import java.util.List;

/**
 * EVFILT_SOCK: what happens to the connection of a socket. What a device tells was sampled with iOS 7.1.2.
 */
class SocketKnote extends FileKnote {

    private static final int EV_EOF = 0x8000; /* EOF detected */

    private static final int NOTE_CONNRESET = 0x00000001; /* Received RST */
    private static final int NOTE_READCLOSED = 0x00000002; /* Read side is shutdown */
    private static final int NOTE_WRITECLOSED = 0x00000004; /* Write side is shutdown */
    private static final int NOTE_TIMEOUT = 0x00000008; /* timeout: rexmt, keep-alive or persist */
    private static final int NOTE_RESUME = 0x00000080; /* output flow-control resumed */
    private static final int NOTE_CONNECTED = 0x00000800; /* socket is connected */
    private static final int NOTE_DISCONNECTED = 0x00001000; /* socket is disconnected */
    private static final int NOTE_CONNINFO_UPDATED = 0x00002000; /* connection info was updated */
    private static final int KNOWN_NOTES = 0x3fff;

    private final SocketIO socket;
    private int wanted;
    private int happened; // since the last report
    private List<Integer> known; // the state at the last look
    private boolean changed = true;

    SocketKnote(KEvent kev, SocketIO socket) {
        super(kev, socket);
        if ((kev.flags & EV_CLEAR) == 0) {
            throw new UnsupportedOperationException("kev=" + kev + ", socket=" + socket);
        }
        this.socket = socket;
        this.known = getState();
        update(kev);
    }

    @Override
    int update(KEvent kev) {
        if ((kev.fflags & ~KNOWN_NOTES) != 0) {
            throw new UnsupportedOperationException("kev=" + kev + ", socket=" + socket);
        }
        wanted = kev.fflags;
        return 0;
    }

    private List<Integer> getState() {
        int ended = socket.getPollEvents() & (DarwinFileIO.INPUT_ENDED | DarwinFileIO.OUTPUT_ENDED);
        return Arrays.asList(socket.getConnectionState(), ended, socket.getPendingError());
    }

    private void look() {
        List<Integer> state = getState();
        if (state.equals(known)) {
            return;
        }
        int connection = state.get(0);
        if (connection != known.get(0)) {
            happened |= getNotes(connection, state.get(2));
        }
        changed |= state.get(2) != 0 || !state.subList(0, 2).equals(known.subList(0, 2)); // not when the guest has got the error
        known = state;
    }

    private int getNotes(int connection, int error) {
        int notes = socket instanceof InetSocketIO ? NOTE_CONNINFO_UPDATED : 0;
        if (connection == SocketIO.SOCKEV_CONNECTED) {
            return notes | NOTE_CONNECTED;
        }
        notes |= NOTE_DISCONNECTED;
        switch (error) {
            case UnixEmulator.ECONNREFUSED:
            case UnixEmulator.ECONNRESET:
                return notes | NOTE_CONNRESET;
            case UnixEmulator.ETIMEDOUT:
                return notes | NOTE_TIMEOUT;
            default:
                return notes;
        }
    }

    /**
     * What a report tells: what has happened, and what holds as long as it does.
     */
    private int getNotes() {
        int notes = happened | NOTE_RESUME; // the output is never suspended
        if ((known.get(1) & DarwinFileIO.INPUT_ENDED) != 0) {
            notes |= NOTE_READCLOSED;
        }
        if ((known.get(1) & DarwinFileIO.OUTPUT_ENDED) != 0) {
            notes |= NOTE_WRITECLOSED;
        }
        return notes & wanted;
    }

    @Override
    boolean isReady() {
        look();
        return changed && (getNotes() != 0 || known.get(2) != 0);
    }

    @Override
    void report(KEvent kev, MessageArea area) {
        int error = known.get(2);
        if (error != 0) {
            flags |= EV_EOF;
        }
        kev.fflags = getNotes();
        kev.data = error == 0 ? known.get(0) : DarwinErrno.fromLinux(error);
        happened = 0;
        changed = false;
    }

}
