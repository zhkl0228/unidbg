package com.github.unidbg.ios.kevent;

import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.DarwinErrno;

import java.util.Arrays;
import java.util.List;

/**
 * EVFILT_READ and EVFILT_WRITE of a socket, a pipe, a terminal or another kqueue
 */
class StreamKnote extends FileKnote {

    private static final int EV_EOF = 0x8000; /* EOF detected */

    private static final int NOTE_LOWAT = 0x00000001; /* low water mark */

    private final KEventSource file;
    private final boolean read;
    private long lowWaterMark; // 0 for that of the file
    private List<Object> reported; // the state that was told last, for EV_CLEAR

    StreamKnote(KEvent kev, KEventSource file) {
        super(kev, file);
        this.file = file;
        this.read = kev.filter == EventQueue.EVFILT_READ;
        setLowWaterMark(kev);
    }

    private void setLowWaterMark(KEvent kev) {
        if ((kev.fflags & ~NOTE_LOWAT) != 0) {
            throw new UnsupportedOperationException("kev=" + kev + ", file=" + file);
        }
        lowWaterMark = (kev.fflags & NOTE_LOWAT) == 0 ? 0 : kev.data;
    }

    @Override
    int update(KEvent kev) {
        setLowWaterMark(kev);
        reported = null;
        return 0;
    }

    private boolean hasEnded(int events) {
        return (events & (read ? DarwinFileIO.INPUT_ENDED : DarwinFileIO.OUTPUT_ENDED)) != 0;
    }

    private List<Object> getState() {
        return Arrays.asList(read ? file.getTotalInput() : file.getTotalSpace(), hasEnded(file.getPollEvents()), file.getPendingError());
    }

    private boolean isThereSomething() {
        int events = file.getPollEvents();
        if ((events & (read ? NewFileIO.POLLIN : NewFileIO.POLLOUT)) == 0) {
            return false;
        }
        return hasEnded(events) || file.getPendingError() != 0 || (read ? file.hasInput(lowWaterMark) : file.hasSpace(lowWaterMark));
    }

    @Override
    boolean isReady() {
        return isThereSomething() && ((flags & EV_CLEAR) == 0 || !getState().equals(reported));
    }

    @Override
    void report(KEvent kev, MessageArea area) {
        boolean ended = hasEnded(file.getPollEvents());
        if (ended) {
            flags |= EV_EOF;
        }
        kev.fflags = ended ? DarwinErrno.fromLinux(file.getPendingError()) : 0;
        kev.data = read ? file.getInputSize() : file.getOutputSpace();
        if ((flags & EV_CLEAR) != 0) {
            reported = getState();
        }
    }

}
