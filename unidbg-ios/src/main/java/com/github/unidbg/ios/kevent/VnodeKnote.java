package com.github.unidbg.ios.kevent;

import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.DarwinInode;

/**
 * EVFILT_VNODE: what happens to a file or a directory, whatever name or descriptor the guest does it with
 */
class VnodeKnote extends FileKnote {

    private final DarwinInode inode;
    private int mask;
    private int fflags;
    private long eventCount; // of the file, up to which the fflags are

    VnodeKnote(KEvent kev, DarwinFileIO file, DarwinInode inode) {
        super(kev, file);
        this.inode = inode;
        this.mask = kev.fflags;
        this.eventCount = inode.getEventCount();
    }

    private void collect() {
        fflags |= inode.getNotesSince(eventCount) & mask;
        eventCount = inode.getEventCount();
    }

    /**
     * What was collected with the old mask is still told.
     */
    @Override
    int update(KEvent kev) {
        collect();
        mask = kev.fflags;
        return 0;
    }

    @Override
    boolean isReady() {
        collect();
        return fflags != 0;
    }

    @Override
    void report(KEvent kev, MessageArea area) {
        kev.fflags = fflags;
        kev.data = 0;
        if ((flags & EV_CLEAR) != 0) {
            fflags = 0;
        }
    }

}
