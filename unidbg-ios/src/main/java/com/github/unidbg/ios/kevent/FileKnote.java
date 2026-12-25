package com.github.unidbg.ios.kevent;

import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.DarwinErrno;

import java.util.Arrays;
import java.util.List;

/**
 * EVFILT_READ and EVFILT_WRITE
 */
class FileKnote extends Knote {

    private static final int EV_EOF = 0x8000; /* EOF detected */

    final KEventSource file;
    private final boolean read;
    private List<Object> reported; // the state that was told last, for EV_CLEAR

    FileKnote(KEvent kev, KEventSource file) {
        super(kev);
        this.file = file;
        this.read = kev.filter == KQueue.EVFILT_READ;
        checkFlags(kev);
    }

    private void checkFlags(KEvent kev) {
        if (kev.fflags != 0) { // NOTE_LOWAT
            throw new UnsupportedOperationException("kev=" + kev + ", file=" + file);
        }
    }

    @Override
    int update(KEvent kev) {
        checkFlags(kev);
        reported = null;
        return 0;
    }

    private boolean hasEnded(int events) {
        return (events & (read ? DarwinFileIO.INPUT_ENDED : DarwinFileIO.OUTPUT_ENDED)) != 0;
    }

    private List<Object> getState() {
        return Arrays.asList(read ? file.getTotalInput() : file.getTotalSpace(), hasEnded(file.getPollEvents()), file.getPendingError());
    }

    @Override
    boolean isReady() {
        return (file.getPollEvents() & (read ? NewFileIO.POLLIN : NewFileIO.POLLOUT)) != 0 &&
                ((flags & EV_CLEAR) == 0 || !getState().equals(reported));
    }

    @Override
    void report(KEvent kev) {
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
