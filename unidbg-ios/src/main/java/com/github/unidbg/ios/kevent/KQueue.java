package com.github.unidbg.ios.kevent;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.DarwinInode;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.file.ios.DatalessFileIO;
import com.github.unidbg.file.ios.RegularFileIO;
import com.github.unidbg.file.ios.StatStructure;
import com.github.unidbg.ios.DarwinErrno;
import com.github.unidbg.ios.DarwinSyscall;
import com.github.unidbg.ios.file.DirectoryFileIO;
import com.github.unidbg.ios.file.DriverFileIO;
import com.github.unidbg.ios.file.SocketIO;
import com.github.unidbg.ios.mach.MachMessenger;
import com.github.unidbg.ios.mach.PortSet;
import com.github.unidbg.ios.mach.PortSpace;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The events that a kqueue watches for. Which of them there are is asked for when the guest waits.
 */
public class KQueue extends DatalessFileIO implements KEventSource {

    private static final Logger log = LoggerFactory.getLogger(KQueue.class);

    static final short EVFILT_READ = -1;
    private static final short EVFILT_WRITE = -2;
    private static final short EVFILT_AIO = -3; /* attached to aio requests */
    private static final short EVFILT_VNODE = -4; /* attached to vnodes */
    private static final short EVFILT_PROC = -5; /* attached to struct proc */
    private static final short EVFILT_SIGNAL = -6; /* attached to struct proc */
    private static final short EVFILT_TIMER = -7; /* timers */
    private static final short EVFILT_MACHPORT = -8; /* Mach portsets */
    private static final short EVFILT_FS = -9; /* Filesystem events */
    private static final short EVFILT_USER = -10; /* User events */
    private static final short EVFILT_UNUSED = -11; // which iOS 7 has nothing for
    private static final short EVFILT_VM = -12; /* Virtual memory events */
    static final short EVFILT_SOCK = -13; /* Socket events */
    private static final short EVFILT_MEMORYSTATUS = -14; /* Memorystatus events */
    private static final int EVFILT_SYSCOUNT = 14; // iOS 7 has that many

    private static final int EV_ADD = 0x0001; /* add event to kq (implies enable) */
    private static final int EV_DELETE = 0x0002; /* delete event from kq */
    static final int EV_ENABLE = 0x0004; /* enable event */
    static final int EV_DISABLE = 0x0008; /* disable event (not reported) */
    static final int EV_ONESHOT = 0x0010; /* only report one occurrence */
    private static final int EV_RECEIPT = 0x0040; /* force EV_ERROR on success, data == 0 */
    private static final int EV_DISPATCH = 0x0080; /* disable event after reporting */
    static final int EV_SYSFLAGS = 0xf000; /* reserved by system */
    private static final int EV_ERROR = 0x4000; /* error, data contains errno */
    private static final int KNOWN_FLAGS = EV_ADD | EV_DELETE | EV_ENABLE | EV_DISABLE | EV_ONESHOT | Knote.EV_CLEAR | EV_RECEIPT | EV_DISPATCH | EV_SYSFLAGS;

    private static final int NOTE_EXIT = 0x80000000; /* process exited */
    private static final int NOTE_EXITSTATUS = 0x04000000; /* exit status to be returned, valid for child process only */
    private static final int NOTE_TRACK = 0x00000001; /* follow across forks */
    private static final int NOTE_TRACKERR = 0x00000002; /* could not track child */
    private static final int NOTE_CHILD = 0x00000004; /* am a child process */

    private static final int KEVENT_SIZE = 32;
    private static final int KEVENT64_SIZE = 48;

    private final Map<Integer, DarwinFileIO> files;
    private final MachMessenger messenger;
    private final List<Knote> notes = new ArrayList<>(); // the next one to tell of first
    private boolean used;
    private boolean extended; // for kevent64, not for kevent

    /**
     * @param files     the open files of the process: one that is closed is no longer watched
     * @param messenger receives the messages for it
     */
    public KQueue(Map<Integer, DarwinFileIO> files, MachMessenger messenger) {
        super(IOConstants.O_RDWR);
        this.files = files;
        this.messenger = messenger;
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
        stat.st_blksize = extended ? KEVENT64_SIZE : KEVENT_SIZE;
        stat.setLastModification(0);
        stat.pack();
        return 0;
    }

    /**
     * A kqueue is for that one of the two calls that comes first.
     *
     * @param extended true for kevent64, false for kevent
     * @return whether it is for the other one
     */
    public boolean isForOther(boolean extended) {
        if (!used) {
            used = true;
            this.extended = extended;
        }
        return this.extended != extended;
    }

    private KEvent getEvent(Pointer list, int index) {
        return extended ? new KEvent64(list.share((long) index * KEVENT64_SIZE)) : new KEvent(list.share((long) index * KEVENT_SIZE));
    }

    /**
     * @param eventlist takes the errors, and the receipts that the changes ask for. It may be the changelist itself.
     * @return how many of these there are, or a negative errno when there is no room for one
     */
    public int change(Emulator<?> emulator, Pointer changelist, int nchanges, Pointer eventlist, int nevents) {
        int count = 0;
        for (int i = 0; i < nchanges; i++) {
            KEvent kev = getEvent(changelist, i);
            kev.unpack();
            int result = register(emulator, kev);
            if (log.isDebugEnabled()) {
                log.debug("change i={}, kev={}, result={}", i, kev, result);
            }
            if ((result != 0 || (kev.flags & EV_RECEIPT) != 0) && count < nevents) {
                KEvent receipt = getEvent(eventlist, count++);
                receipt.ident = kev.ident;
                receipt.filter = kev.filter;
                receipt.flags = EV_ERROR;
                receipt.data = DarwinErrno.fromLinux(-result);
                receipt.udata = kev.udata;
                receipt.pack();
            } else if (result != 0) {
                return result;
            }
        }
        return count;
    }

    private void removeClosed() {
        notes.removeIf(note -> note instanceof FileKnote && !((FileKnote) note).isFor(files.get((int) note.ident)));
    }

    /**
     * @return 0 or the negative errno
     */
    private int register(Emulator<?> emulator, KEvent kev) {
        if ((kev.flags & ~KNOWN_FLAGS & 0xffff) != 0) {
            throw new UnsupportedOperationException("kev=" + kev);
        }
        if (kev.filter >= 0 || kev.filter < -EVFILT_SYSCOUNT) {
            return -UnixEmulator.EINVAL;
        }
        removeClosed();
        boolean forFile = kev.filter == EVFILT_READ || kev.filter == EVFILT_WRITE || kev.filter == EVFILT_VNODE || kev.filter == EVFILT_SOCK;
        if (forFile && !files.containsKey((int) kev.ident)) {
            return -UnixEmulator.EBADF;
        }
        Knote note = notes.stream().filter(n -> n.ident == kev.ident && n.filter == kev.filter).findFirst().orElse(null);
        if (note == null) {
            return (kev.flags & (EV_ADD | EV_DELETE)) == EV_ADD ? add(emulator, kev) : -UnixEmulator.ENOENT;
        }
        if ((kev.flags & EV_DELETE) != 0) {
            notes.remove(note);
            return 0;
        }
        return note.registerAgain(kev);
    }

    private int add(Emulator<?> emulator, KEvent kev) {
        Knote note;
        switch (kev.filter) {
            case EVFILT_READ:
            case EVFILT_WRITE:
            case EVFILT_VNODE:
            case EVFILT_SOCK:
                DarwinFileIO file = files.get((int) kev.ident);
                if (file instanceof KQueue && kev.filter != EVFILT_READ) {
                    return -UnixEmulator.EPERM; // the other events of a queue do not exist
                }
                note = createFileKnote(emulator, kev, file);
                if (note == null) {
                    return -UnixEmulator.EINVAL;
                }
                break;
            case EVFILT_PROC:
                int error = checkProcess(emulator, kev);
                if (error != 0) {
                    return error;
                }
                note = new ProcessKnote(kev, isOwnProcess(emulator, kev));
                break;
            case EVFILT_TIMER:
                note = new TimerKnote(kev);
                int result = note.update(kev);
                if (result != 0) {
                    return result;
                }
                break;
            case EVFILT_USER:
                note = new UserKnote(kev);
                break;
            case EVFILT_SIGNAL:
                note = new SignalKnote(kev);
                break;
            case EVFILT_AIO:
            case EVFILT_UNUSED:
                return -DarwinSyscall.ENOTSUP;
            case EVFILT_MACHPORT: {
                PortSpace ports = messenger.getPorts();
                PortSet set = ports.getSet((int) kev.ident);
                if (set == null) {
                    return ports.hasName((int) kev.ident) ? -DarwinSyscall.ENOTSUP : -UnixEmulator.ENOENT;
                }
                note = new MachPortKnote(kev, messenger, set);
                break;
            }
            case EVFILT_FS:
            case EVFILT_VM:
            case EVFILT_MEMORYSTATUS:
                note = new SilentKnote(kev);
                break;
            default:
                throw new UnsupportedOperationException("kev=" + kev);
        }
        notes.add(note);
        return 0;
    }

    /**
     * @return null when there is no such event for the file
     */
    private static FileKnote createFileKnote(Emulator<?> emulator, KEvent kev, DarwinFileIO file) {
        if (kev.filter == EVFILT_VNODE) {
            DarwinInode inode = file.getInode(emulator);
            return inode == null ? null : new VnodeKnote(kev, file, inode);
        }
        if (kev.filter == EVFILT_SOCK) {
            return file.isSocket() ? new SocketKnote(kev, (SocketIO) file) : null;
        }
        if (file instanceof KEventSource) {
            return new StreamKnote(kev, (KEventSource) file);
        }
        if (file instanceof RegularFileIO) {
            return new RegularFileKnote(kev, (RegularFileIO) file, file.getInode(emulator));
        }
        if (file instanceof DirectoryFileIO || file instanceof DriverFileIO) {
            return null;
        }
        throw new UnsupportedOperationException("kev=" + kev + ", file=" + file);
    }

    private static boolean isOwnProcess(Emulator<?> emulator, KEvent kev) {
        return kev.ident == emulator.getPid();
    }

    /**
     * @return 0 or the negative errno
     */
    private static int checkProcess(Emulator<?> emulator, KEvent kev) {
        if ((kev.fflags & (NOTE_TRACK | NOTE_TRACKERR | NOTE_CHILD)) != 0) {
            return -DarwinSyscall.ENOTSUP;
        }
        if (!isOwnProcess(emulator, kev) && kev.ident != DarwinSyscall.LAUNCHD_PID) {
            return -UnixEmulator.ESRCH;
        }
        final int exitStatus = NOTE_EXIT | NOTE_EXITSTATUS; // only the parent gets it
        return (kev.fflags & exitStatus) == exitStatus ? -UnixEmulator.EACCES : 0;
    }

    /**
     * The process gets a signal, whatever it does with it.
     */
    public void onSignal(int signum) {
        notes.forEach(note -> note.onSignal(signum));
    }

    private static boolean hasEvent(Knote note) {
        return note.isEnabled() && note.isReady();
    }

    /**
     * @return whether there is an event to tell of
     */
    @Override
    public boolean canRead() {
        removeClosed();
        return notes.stream().anyMatch(KQueue::hasEvent);
    }

    /**
     * @return how many events the list got
     */
    public int getEvents(Pointer eventlist, int nevents) {
        removeClosed();
        int count = 0;
        for (Knote note : new ArrayList<>(notes)) {
            if (count == nevents) {
                break;
            }
            if (!hasEvent(note)) {
                continue;
            }
            KEvent kev = getEvent(eventlist, count++);
            note.fill(kev);
            kev.pack();
            if (log.isDebugEnabled()) {
                log.debug("getEvents kev={}", kev);
            }
            notes.remove(note);
            if ((note.flags & EV_ONESHOT) == 0) {
                notes.add(note); // to the end: each has its turn when there are more than nevents
            }
            if ((note.flags & EV_DISPATCH) != 0) {
                note.disable(); // until EV_ENABLE
            }
        }
        return count;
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
        return notes.stream().filter(KQueue::hasEvent).count();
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
        notes.clear();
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
