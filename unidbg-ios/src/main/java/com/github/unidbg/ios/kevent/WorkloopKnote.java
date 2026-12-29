package com.github.unidbg.ios.kevent;

import com.github.unidbg.ios.mach.MachPort;
import com.github.unidbg.ios.mach.ThreadPort;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;

/**
 * EVFILT_WORKLOOP: a serial queue of libdispatch wants a thread that runs its blocks, or a thread waits until it may run a
 * block of the queue itself. Each change may depend on the state of the queue, a word in memory that also tells which thread
 * has the queue.
 */
public final class WorkloopKnote extends Knote {

    private static final int NOTE_WL_THREAD_REQUEST = 0x00000001;
    private static final int NOTE_WL_SYNC_WAIT = 0x00000004;
    private static final int NOTE_WL_SYNC_WAKE = 0x00000008;
    private static final int NOTE_WL_SYNC_IPC = 0x80000000; /* a thread waits for the answer that the queue sends to a port */
    private static final int NOTE_WL_COMMANDS_MASK = 0x8000000f;
    private static final int NOTE_WL_UPDATE_QOS = 0x00000010;
    private static final int NOTE_WL_END_OWNERSHIP = 0x00000020;
    private static final int NOTE_WL_DISCOVER_OWNER = 0x00000080;
    private static final int NOTE_WL_IGNORE_ESTALE = 0x00000100; /* a state that is another one is no error */
    private static final int NOTE_WL_UPDATES_MASK = 0x000001f0;

    // the extensions
    private static final int EXTIDX_WL_ADDR = 1;
    private static final int EXTIDX_WL_MASK = 2;
    private static final int EXTIDX_WL_VALUE = 3;

    private static final int PORT_FLAGS = 3; // which the name of any port has, and the state of a queue has other uses for

    private final Workloop loop;
    private int fflags;
    private long data;
    private boolean active;
    private ThreadPort waiter; // for NOTE_WL_SYNC_WAIT

    WorkloopKnote(KEvent kev, Workloop loop) {
        super(kev);
        this.loop = loop;
        this.fflags = kev.fflags;
        this.data = kev.data;
    }

    boolean isThreadRequest() {
        return (fflags & NOTE_WL_THREAD_REQUEST) != 0;
    }

    /**
     * The guest registers it.
     *
     * @return 0, {@link #KEPT} when it is not to be added although that is no error, or the negative errno
     */
    int attach(KEvent kev) {
        int command = fflags & NOTE_WL_COMMANDS_MASK;
        switch (command) {
            case NOTE_WL_THREAD_REQUEST:
                if (ident != loop.getId()) {
                    return -UnixEmulator.EINVAL;
                }
                if (loop.hasThreadRequest()) {
                    return -UnixEmulator.EALREADY;
                }
                break;
            case NOTE_WL_SYNC_WAIT:
            case NOTE_WL_SYNC_WAKE:
                if (ident == loop.getId() || isEnabled() || (fflags & NOTE_WL_END_OWNERSHIP) != 0) {
                    return -UnixEmulator.EINVAL;
                }
                break;
            case NOTE_WL_SYNC_IPC:
                if (isEnabled() || (fflags & (NOTE_WL_UPDATE_QOS | NOTE_WL_DISCOVER_OWNER)) != 0) {
                    return -UnixEmulator.EINVAL;
                }
                break;
            default:
                return -UnixEmulator.EINVAL;
        }
        int error = checkState(kev);
        if (error != 0) {
            return error;
        }
        if (command == NOTE_WL_SYNC_IPC) {
            return -UnixEmulator.ENOENT; // it only passes on the priority of that thread, and none has given it to the port
        }
        flags |= EV_CLEAR;
        return start(command);
    }

    @Override
    int update(KEvent kev) {
        int error = checkFlags(kev);
        if (error == 0) {
            error = checkState(kev);
        }
        setExtensions(kev.getExtensions());
        if (error != 0) {
            return error == KEPT ? 0 : error;
        }
        fflags = fflags & ~NOTE_WL_UPDATES_MASK | kev.fflags;
        data = kev.data;
        return start(kev.fflags & NOTE_WL_COMMANDS_MASK);
    }

    @Override
    boolean updatesPriority(KEvent kev) {
        return (kev.fflags & NOTE_WL_UPDATE_QOS) != 0;
    }

    private int start(int command) {
        if (command == NOTE_WL_THREAD_REQUEST) {
            active = true;
        } else if (command == NOTE_WL_SYNC_WAIT && !isWoken()) {
            ThreadPort thread = loop.getCurrentThread();
            if (waiter != null && waiter != thread) {
                return -UnixEmulator.EXDEV;
            }
            waiter = thread;
            loop.setWaiting(this);
        }
        return 0;
    }

    /**
     * @param change a struct kevent_qos_s
     */
    public boolean isFor(Pointer change) {
        return change.getLong(0) == ident;
    }

    /**
     * @return whether the thread that waits is to go on
     */
    public boolean isWoken() {
        return (fflags & NOTE_WL_SYNC_WAKE) != 0;
    }

    @Override
    int checkDelete(KEvent kev) {
        int error = checkFlags(kev);
        if (error == 0) {
            error = checkState(kev);
        }
        setExtensions(kev.getExtensions());
        if (error == 0) {
            fflags |= NOTE_WL_SYNC_WAKE;
        }
        return error;
    }

    /**
     * @return 0 or the negative errno
     */
    private int checkFlags(KEvent kev) {
        boolean delete = (kev.flags & EventQueue.EV_DELETE) != 0;
        if (delete && (kev.fflags & (NOTE_WL_DISCOVER_OWNER | NOTE_WL_UPDATE_QOS)) != 0) {
            return -UnixEmulator.EINVAL;
        }
        if ((kev.fflags & NOTE_WL_UPDATE_QOS) != 0) {
            if (!isThreadRequest()) {
                return -UnixEmulator.EINVAL;
            }
            if (Priority.getQos(kev.getQos()) == 0) {
                return -UnixEmulator.ERANGE;
            }
        }
        int command = kev.fflags & NOTE_WL_COMMANDS_MASK;
        boolean valid;
        switch (command) {
            case NOTE_WL_THREAD_REQUEST:
                valid = isThreadRequest();
                break;
            case NOTE_WL_SYNC_WAIT:
            case NOTE_WL_SYNC_WAKE:
                valid = !isThreadRequest() && (delete || (kev.flags & EventQueue.EV_ENABLE) == 0) &&
                        (command == NOTE_WL_SYNC_WAKE || (kev.fflags & NOTE_WL_END_OWNERSHIP) == 0);
                break;
            default:
                valid = false;
                break;
        }
        return valid ? 0 : -UnixEmulator.EINVAL;
    }

    /**
     * Compares the state of the queue with what the guest takes it to be, and finds out who has the queue. The guest gets the
     * state, which may be a newer one.
     *
     * @return 0, {@link #KEPT} when the state is another one and the guest does not mind, or the negative errno
     */
    private int checkState(KEvent kev) {
        long[] ext = kev.getExtensions();
        ThreadPort owner = loop.getOwner();
        int error = 0;
        if (ext[EXTIDX_WL_ADDR] != 0) {
            Pointer address = loop.emulator.getMemory().pointer(ext[EXTIDX_WL_ADDR]);
            long expected = ext[EXTIDX_WL_VALUE];
            long state = address.getLong(0);
            ext[EXTIDX_WL_VALUE] = state;
            int name = (int) state & ~PORT_FLAGS;
            if (((state ^ expected) & ext[EXTIDX_WL_MASK]) != 0) {
                error = (kev.fflags & NOTE_WL_IGNORE_ESTALE) != 0 ? KEPT : -UnixEmulator.ESTALE;
            } else if ((kev.fflags & NOTE_WL_DISCOVER_OWNER) != 0 && name != 0) {
                MachPort port = loop.messenger.getPorts().getPort(name | PORT_FLAGS);
                if (!(port instanceof ThreadPort)) {
                    return -UnixEmulator.EOWNERDEAD;
                }
                owner = (ThreadPort) port;
            }
        }
        if ((kev.fflags & NOTE_WL_END_OWNERSHIP) != 0 && owner == loop.getCurrentThread()) {
            owner = null;
        }
        loop.setOwner(owner);
        return error;
    }

    /**
     * While another thread has the queue it runs the blocks.
     */
    @Override
    boolean isReady() {
        return active && loop.getOwner() == null;
    }

    @Override
    void report(KEvent kev, MessageArea area) {
        kev.fflags = fflags;
        kev.data = data;
        active = false; // until the guest registers it again
    }

}
