package com.github.unidbg.ios.kevent;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.DarwinInode;
import com.github.unidbg.file.ios.RegularFileIO;
import com.github.unidbg.ios.DarwinErrno;
import com.github.unidbg.ios.DarwinSyscall;
import com.github.unidbg.ios.file.DirectoryFileIO;
import com.github.unidbg.ios.file.DriverFileIO;
import com.github.unidbg.ios.file.SocketIO;
import com.github.unidbg.ios.mach.MachMessenger;
import com.github.unidbg.ios.mach.MessageSource;
import com.github.unidbg.ios.mach.NotificationCenter;
import com.github.unidbg.ios.mach.PortSpace;
import com.github.unidbg.thread.GuestProcess;
import com.github.unidbg.thread.GuestProcesses;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

/**
 * Watches for events. Which of them there are is asked for when the guest waits.
 */
class EventQueue {

    private static final Logger log = LoggerFactory.getLogger(EventQueue.class);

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
    private static final short EVFILT_UNUSED = -11; // which no kernel has anything for
    private static final short EVFILT_VM = -12; /* Virtual memory events */
    static final short EVFILT_SOCK = -13; /* Socket events */
    private static final short EVFILT_MEMORYSTATUS = -14; /* Memorystatus events */
    private static final int OLDER_FILTERS = 14; // up to iOS 9
    static final short EVFILT_WORKLOOP = -17; /* Workloop events */
    private static final int LATER_FILTERS = 17;

    static final int EV_ADD = 0x0001; /* add event to kq (implies enable) */
    static final int EV_DELETE = 0x0002; /* delete event from kq */
    static final int EV_ENABLE = 0x0004; /* enable event */
    static final int EV_DISABLE = 0x0008; /* disable event (not reported) */
    static final int EV_ONESHOT = 0x0010; /* only report one occurrence */
    private static final int EV_RECEIPT = 0x0040; /* force EV_ERROR on success, data == 0 */
    static final int EV_DISPATCH = 0x0080; /* disable event after reporting */
    static final int EV_UDATA_SPECIFIC = 0x0100; /* unique kevent per udata value */
    static final int EV_DISPATCH2 = EV_DISPATCH | EV_UDATA_SPECIFIC;
    static final int EV_VANISHED = 0x0200; /* report that source has vanished, only valid with EV_DISPATCH2 */
    static final int EV_SYSFLAGS = 0xf000; /* reserved by system */
    static final int EV_ERROR = 0x4000; /* error, data contains errno */
    private static final int KNOWN_FLAGS = EV_ADD | EV_DELETE | EV_ENABLE | EV_DISABLE | EV_ONESHOT | Knote.EV_CLEAR | EV_RECEIPT | EV_DISPATCH2 | EV_VANISHED | EV_SYSFLAGS;

    static final int NOTE_EXIT = 0x80000000; /* process exited */
    static final int NOTE_EXITSTATUS = 0x04000000; /* exit status to be returned, valid for child process only */
    private static final int NOTE_TRACK = 0x00000001; /* follow across forks */
    private static final int NOTE_TRACKERR = 0x00000002; /* could not track child */
    private static final int NOTE_CHILD = 0x00000004; /* am a child process */

    final Emulator<?> emulator;
    private final Map<Integer, DarwinFileIO> files;
    final MachMessenger messenger;
    private final boolean later;
    final List<Knote> notes = new ArrayList<>(); // the next one to tell of first

    /**
     * @param files     the open files of the process: one that is closed is no longer watched
     * @param messenger receives the messages for it
     * @param later     whether the kernel is that of iOS 10 or newer
     */
    EventQueue(Emulator<?> emulator, Map<Integer, DarwinFileIO> files, MachMessenger messenger, boolean later) {
        this.emulator = emulator;
        this.files = files;
        this.messenger = messenger;
        this.later = later;
    }

    /**
     * @param eventlist takes the errors, and the receipts that the changes ask for. It may be the changelist itself.
     * @return how many of these there are, or a negative errno when there is no room for one
     */
    final int change(KEventFormat format, Pointer changelist, int nchanges, Pointer eventlist, int nevents) {
        int count = 0;
        for (int i = 0; i < nchanges; i++) {
            KEvent kev = format.getEvent(changelist, i);
            kev.unpack();
            int result = register(kev);
            if (log.isDebugEnabled()) {
                log.debug("change queue={}, i={}, kev={}, result={}", this, i, kev, result);
            }
            if ((result != 0 || (kev.flags & EV_RECEIPT) != 0) && count < nevents) {
                KEvent receipt = format.getEvent(eventlist, count++);
                receipt.set(kev);
                receipt.flags = (short) (later ? kev.flags & ~EV_SYSFLAGS | EV_ERROR : EV_ERROR);
                receipt.data = DarwinErrno.fromLinux(-result);
                receipt.pack();
            } else if (result != 0) {
                return result;
            }
        }
        return count;
    }

    /**
     * What is watched may be gone: nothing more is told of a file then, unless the guest asks to be told just that.
     */
    private void checkSources() {
        notes.removeIf(note -> note.isSourceGone(files) && !note.vanish() && note instanceof FileKnote);
    }

    /**
     * @return the priority that the thread gets for the event, of which this one makes nothing
     */
    int getPriority(KEvent kev) {
        return 0;
    }

    /**
     * @return 0 or the negative errno
     */
    int register(KEvent kev) {
        if ((kev.flags & ~KNOWN_FLAGS & 0xffff) != 0) {
            throw new UnsupportedOperationException("kev=" + kev);
        }
        if (kev.filter >= 0 || kev.filter < -(later ? LATER_FILTERS : OLDER_FILTERS)) {
            return -UnixEmulator.EINVAL;
        }
        if ((kev.flags & EV_VANISHED) != 0 && (kev.flags & (EV_ADD | EV_DISPATCH2)) != (EV_ADD | EV_DISPATCH2)) {
            return -UnixEmulator.EINVAL;
        }
        checkSources();
        boolean adds = (kev.flags & (EV_ADD | EV_DELETE)) == EV_ADD;
        Knote note = notes.stream().filter(n -> n.isFor(kev)).findFirst().orElse(null);
        if (!later || note == null && adds) { // the newer kernel takes changes for a file that vanished
            boolean forFile = kev.filter == EVFILT_READ || kev.filter == EVFILT_WRITE || kev.filter == EVFILT_VNODE || kev.filter == EVFILT_SOCK;
            if (forFile && !files.containsKey((int) kev.ident)) {
                return -UnixEmulator.EBADF;
            }
        }
        if ((kev.flags & (EV_DISABLE | EV_DELETE)) == 0 && !hasPriority(note, kev)) {
            return -UnixEmulator.ERANGE;
        }
        if (note == null) {
            return adds ? add(kev) : getDeleteResult(kev);
        }
        if ((kev.flags & EV_DELETE) == 0) {
            if (kev.getQos() != 0 && note.updatesPriority(kev)) {
                note.setPriority(getPriority(kev));
            }
            return note.registerAgain(kev);
        }
        int result = note.delete(kev);
        if (result == 0) {
            notes.remove(note);
        }
        return result == Knote.KEPT ? 0 : result;
    }

    /**
     * @param note null when it is not registered yet
     * @return whether an event has the priority that this queue needs
     */
    boolean hasPriority(Knote note, KEvent kev) {
        return true;
    }

    /**
     * @return the negative errno for an event that is not registered, or 0
     */
    int getDeleteResult(KEvent kev) {
        return -UnixEmulator.ENOENT;
    }

    private int add(KEvent kev) {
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
                note = createFileKnote(kev, file);
                if (note == null) {
                    return -UnixEmulator.EINVAL;
                }
                break;
            case EVFILT_PROC:
                int error = checkProcess(kev);
                if (error != 0) {
                    return error;
                }
                note = new ProcessKnote(kev, getProcesses().find((int) kev.ident), kev.ident == emulator.getPid());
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
                int name = (int) kev.ident;
                MessageSource source = later ? ports.getSource(name) : ports.getSet(name); // the older kernel only knows sets
                if (source == null) {
                    return ports.hasName(name) ? -DarwinSyscall.ENOTSUP : -UnixEmulator.ENOENT;
                }
                note = new MachPortKnote(kev, messenger, source);
                break;
            }
            case EVFILT_FS:
            case EVFILT_VM:
            case EVFILT_MEMORYSTATUS:
                note = new SilentKnote(kev);
                break;
            case EVFILT_WORKLOOP:
                return addWorkloopNote(kev);
            default:
                throw new UnsupportedOperationException("kev=" + kev);
        }
        add(note, kev);
        return 0;
    }

    final void add(Knote note, KEvent kev) {
        note.setPriority(getPriority(kev));
        notes.add(note);
    }

    /**
     * @return 0 or the negative errno
     */
    int addWorkloopNote(KEvent kev) {
        return -DarwinSyscall.ENOTSUP;
    }

    /**
     * @return null when there is no such event for the file
     */
    private FileKnote createFileKnote(KEvent kev, DarwinFileIO file) {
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

    private GuestProcesses getProcesses() {
        return emulator.getThreadDispatcher().getProcesses();
    }

    /**
     * @return 0 or the negative errno
     */
    private int checkProcess(KEvent kev) {
        if ((kev.fflags & (NOTE_TRACK | NOTE_TRACKERR | NOTE_CHILD)) != 0) {
            return -DarwinSyscall.ENOTSUP;
        }
        GuestProcess process = getProcesses().find((int) kev.ident);
        if (process == null ? kev.ident != DarwinSyscall.LAUNCHD_PID && kev.ident != NotificationCenter.PID : process.isEnded()) {
            return -UnixEmulator.ESRCH;
        }
        final int exitStatus = NOTE_EXIT | NOTE_EXITSTATUS; // only the parent gets it
        return (kev.fflags & exitStatus) == exitStatus && (process == null || process.getParent() != getProcesses().getCurrent()) ? -UnixEmulator.EACCES : 0;
    }

    /**
     * The process gets a signal, whatever it does with it.
     */
    public final void onSignal(int signum) {
        notes.forEach(note -> note.onSignal(signum));
    }

    final boolean hasEvent(Predicate<Knote> which) {
        checkSources();
        return notes.stream().anyMatch(note -> which.test(note) && note.hasEvent());
    }

    /**
     * @param area where the messages go that come with events, null when these cannot have any without a buffer
     * @return how many events the list got
     */
    final int getEvents(KEventFormat format, Pointer eventlist, int nevents, MessageArea area, Predicate<Knote> which) {
        checkSources();
        int count = 0;
        for (Knote note : new ArrayList<>(notes)) {
            if (count == nevents) {
                break;
            }
            if (!which.test(note) || !note.hasEvent()) {
                continue;
            }
            KEvent kev = format.getEvent(eventlist, count++);
            boolean last = note.tell(kev, area);
            kev.pack();
            if (log.isDebugEnabled()) {
                log.debug("getEvents queue={}, kev={}", this, kev);
            }
            notes.remove(note);
            if (!last) {
                notes.add(note); // to the end: each has its turn when there are more than nevents
            }
        }
        return count;
    }

}
