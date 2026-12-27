package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.DarwinInode;
import com.github.unidbg.unix.LockCalls;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.FileLocks.Lock;
import com.github.unidbg.unix.struct.LockLayout;
import com.github.unidbg.unix.struct.TimeSpec;
import com.sun.jna.Pointer;

import java.util.Objects;

/**
 * The locks of Darwin, where those of flock and of fcntl keep each other out.
 */
final class DarwinLocks extends LockCalls<DarwinFileIO> {

    private static final int F_GETLK = 7;
    private static final int F_SETLK = 8;
    private static final int F_SETLKW = 9;
    private static final int F_SETLKWTIMEOUT = 10;
    private static final int F_OFD_SETLK = 90;
    private static final int F_OFD_SETLKW = 91;
    private static final int F_OFD_GETLK = 92;
    private static final int F_OFD_SETLKWTIMEOUT = 93;

    private static final int FLOCK_SIZE = 24; // where the time is that a struct flocktimeout has behind the struct flock

    private final DarwinSyscallHandler handler;

    DarwinLocks(DarwinSyscallHandler handler, Emulator<DarwinFileIO> emulator) {
        super(handler, emulator);
        this.handler = handler;
    }

    int flock(DarwinFileIO file, int operation) {
        if (file == null) {
            return -UnixEmulator.EBADF;
        }
        DarwinInode inode = file.getInode(emulator);
        if (inode == null) {
            return -DarwinSyscall.ENOTSUP;
        }
        if ((operation & LOCK_UN) != 0) {
            locks.remove(inode, file);
            return 0;
        }
        if ((operation & (LOCK_EX | LOCK_SH)) == 0) {
            return -UnixEmulator.EBADF;
        }
        return lock(locks, inode, createLock(file, (operation & LOCK_EX) != 0), (operation & LOCK_NB) == 0 ? NO_LIMIT : NO_WAIT);
    }

    private static Lock createLock(DarwinFileIO file, boolean exclusive) {
        return new Lock(file, exclusive, 0, Long.MAX_VALUE);
    }

    /**
     * @return whether flock would not have to wait
     */
    boolean canLock(DarwinFileIO file, boolean exclusive) {
        return locks.findConflict(file.getInode(emulator), createLock(file, exclusive)) == null;
    }

    /**
     * Locks all of a file that {@link #canLock(DarwinFileIO, boolean)} is true for.
     */
    void lock(DarwinFileIO file, boolean exclusive) {
        locks.add(file.getInode(emulator), createLock(file, exclusive));
    }

    /**
     * The kernel of iOS 7.1 does not have those of an open file. Its library passes on only the lower half of the pointer.
     */
    boolean isCommand(int cmd) {
        return cmd >= F_GETLK && cmd <= F_SETLKWTIMEOUT || cmd >= F_OFD_SETLK && cmd <= F_OFD_SETLKWTIMEOUT && handler.hasNewerKernel();
    }

    int fcntl(DarwinFileIO file, int cmd, Pointer pointer) {
        DarwinInode inode = file.getInode(emulator);
        if (inode == null) {
            return -UnixEmulator.EBADF;
        }
        if (pointer == null) {
            return -UnixEmulator.EFAULT;
        }
        Object owner = cmd >= F_OFD_SETLK ? file : process;
        switch (cmd) {
            case F_GETLK:
            case F_OFD_GETLK:
                return getLock(file, inode, owner, LockLayout.DARWIN, pointer);
            case F_SETLK:
            case F_OFD_SETLK:
                return setLock(file, inode, owner, LockLayout.DARWIN, pointer, NO_WAIT);
            case F_SETLKW:
            case F_OFD_SETLKW:
                return setLock(file, inode, owner, LockLayout.DARWIN, pointer, NO_LIMIT);
            default: {
                long timeout = Objects.requireNonNull(TimeSpec.createTimeSpec(emulator, pointer.share(FLOCK_SIZE))).toMillis();
                return setLock(file, inode, owner, LockLayout.DARWIN, pointer, Math.max(timeout, 1));
            }
        }
    }

}
