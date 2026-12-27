package com.github.unidbg.ios.kevent;

import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.ios.DarwinInode;
import com.github.unidbg.file.ios.RegularFileIO;

/**
 * EVFILT_READ and EVFILT_WRITE of a regular file: whether the offset of the descriptor is not at the end, and always. A low
 * water mark is ignored.
 */
class RegularFileKnote extends FileKnote {

    private static final long NOT_REPORTED = -1;

    private final RegularFileIO file;
    private final DarwinInode inode;
    private long reported = NOT_REPORTED; // the event count of the file when it was told last, for EV_CLEAR

    RegularFileKnote(KEvent kev, RegularFileIO file, DarwinInode inode) {
        super(kev, file);
        this.file = file;
        this.inode = inode;
    }

    @Override
    int update(KEvent kev) {
        reported = NOT_REPORTED;
        return 0;
    }

    /**
     * @return less than 0 for an offset behind the end
     */
    private long getData() {
        return filter == EventQueue.EVFILT_READ ? file.getLength() - file.lseek(0, FileIO.SEEK_CUR) : 1;
    }

    /**
     * With EV_CLEAR this is told again after anything has happened to the file, but not after a read.
     */
    @Override
    boolean isReady() {
        return getData() != 0 && ((flags & EV_CLEAR) == 0 || inode.getEventCount() != reported);
    }

    @Override
    void report(KEvent kev, MessageArea area) {
        kev.fflags = 0;
        kev.data = getData();
        reported = inode.getEventCount();
    }

}
