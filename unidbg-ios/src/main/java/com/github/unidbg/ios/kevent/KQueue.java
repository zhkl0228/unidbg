package com.github.unidbg.ios.kevent;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.DatalessFileIO;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.file.ios.StatStructure;
import com.github.unidbg.ios.mach.MachMessenger;
import com.github.unidbg.unix.IO;
import com.sun.jna.Pointer;

import java.util.Map;

/**
 * What the guest gets from kqueue().
 */
public class KQueue extends DatalessFileIO implements KEventSource {

    private final EventQueue events;
    private KEventFormat format; // of the call that came first, which is the one that it is for

    /**
     * @param files     the open files of the process: one that is closed is no longer watched
     * @param messenger receives the messages for it
     * @param later     whether the kernel is newer than that of iOS 7
     */
    public KQueue(Emulator<?> emulator, Map<Integer, DarwinFileIO> files, MachMessenger messenger, boolean later) {
        super(IOConstants.O_RDWR);
        this.events = new EventQueue(emulator, files, messenger, later);
    }

    /**
     * It has neither a number nor permissions.
     */
    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        stat.st_dev = 0;
        stat.st_mode = IO.S_IFIFO;
        stat.st_nlink = 0;
        stat.st_ino = 0;
        stat.st_uid = 0;
        stat.st_gid = 0;
        stat.setSize(getInputSize());
        stat.setBlockCount(0);
        stat.st_blksize = (format == null ? KEventFormat.KEVENT : format).size;
        stat.setLastModification(0);
        stat.pack();
        return 0;
    }

    /**
     * @return whether it is for another one of the calls
     */
    public boolean isForOther(KEventFormat format) {
        if (this.format == null) {
            this.format = format;
        }
        return this.format != format;
    }

    /**
     * @param eventlist takes the errors, and the receipts that the changes ask for. It may be the changelist itself.
     * @return how many of these there are, or a negative errno when there is no room for one
     */
    public int change(Pointer changelist, int nchanges, Pointer eventlist, int nevents) {
        return events.change(format, changelist, nchanges, eventlist, nevents);
    }

    /**
     * The process gets a signal, whatever it does with it.
     */
    public void onSignal(int signum) {
        events.onSignal(signum);
    }

    /**
     * @return whether there is an event to tell of
     */
    @Override
    public boolean canRead() {
        return events.hasEvent(note -> true);
    }

    /**
     * @param area where the messages go that come with events, null when these cannot have any without a buffer
     * @return how many events the list got
     */
    public int getEvents(Pointer eventlist, int nevents, MessageArea area) {
        return events.getEvents(format, eventlist, nevents, area, note -> true);
    }

    @Override
    public int getPollEvents() {
        return canRead() ? POLLIN : 0;
    }

    @Override
    public boolean hasInput(long lowWaterMark) {
        return true; // it is ignored
    }

    @Override
    public boolean hasSpace(long lowWaterMark) {
        throw new UnsupportedOperationException();
    }

    @Override
    public long getInputSize() {
        return events.notes.stream().filter(Knote::hasEvent).count();
    }

    @Override
    public long getOutputSpace() {
        throw new UnsupportedOperationException();
    }

    @Override
    public int getPendingError() {
        return 0;
    }

    @Override
    public long getTotalInput() {
        throw new UnsupportedOperationException();
    }

    @Override
    public long getTotalSpace() {
        throw new UnsupportedOperationException();
    }

    private boolean closed;

    @Override
    public void close() {
        events.notes.clear();
        closed = true;
    }

    /**
     * @return whether another thread closed it, while one may still wait for its events
     */
    public boolean isClosed() {
        return closed;
    }

    @Override
    public String toString() {
        return "KQueue@" + Integer.toHexString(hashCode());
    }

}
