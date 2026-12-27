package com.github.unidbg.ios;

import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;

import java.util.HashMap;
import java.util.Map;

/**
 * The descriptors that only those may close who know the guard. What a device answers was sampled with iOS 7.1.2, which kills a
 * process that closes one without it: here it is closed.
 */
final class DescriptorGuards {

    private static final int GUARD_DUP = 1 << 1; // which every guard has to have
    private static final int GUARD_ALL = 0xf;

    private static final int FD_CLOFORK = 2; /* close-on-fork flag */

    private static final class Guard {
        final DarwinFileIO file;
        final long id;
        final int flags;

        Guard(DarwinFileIO file, long id, int flags) {
            this.file = file;
            this.id = id;
            this.flags = flags;
        }
    }

    private final DarwinSyscallHandler handler;
    private final Map<Integer, DarwinFileIO> files;
    private final Map<Integer, Guard> guards = new HashMap<>();

    DescriptorGuards(DarwinSyscallHandler handler, Map<Integer, DarwinFileIO> files) {
        this.handler = handler;
        this.files = files;
    }

    private Guard get(int fd) {
        Guard guard = guards.get(fd);
        return guard == null || guard.file != files.get(fd) ? null : guard; // else the descriptor is another one now
    }

    /**
     * @param guard an id of 64 bits
     */
    static boolean isInvalid(Pointer guard, int flags) {
        return guard.getLong(0) == 0 || (flags & GUARD_DUP) == 0 || (flags & ~GUARD_ALL) != 0;
    }

    void add(int fd, Pointer guard, int flags) {
        guards.put(fd, new Guard(files.get(fd), guard.getLong(0), flags));
    }

    /**
     * @return 0 when the guard is the one of the descriptor, or the negative errno
     */
    int check(int fd, Pointer guard) {
        if (!files.containsKey(fd)) {
            return -UnixEmulator.EBADF;
        }
        Guard current = get(fd);
        return current == null ? -UnixEmulator.EINVAL : current.id == guard.getLong(0) ? 0 : -UnixEmulator.EPERM;
    }

    /**
     * @param guard     null for a descriptor that has none yet
     * @param newGuard  null to take it away
     * @param fileFlags gets the flags as F_GETFD gives them, and has the new ones when the guard is taken away. It may be null
     * @return 0 or the negative errno
     */
    int change(int fd, Pointer guard, int flags, Pointer newGuard, int newFlags, Pointer fileFlags) {
        if (!files.containsKey(fd)) {
            return -UnixEmulator.EBADF;
        }
        if (newGuard != null && (newGuard.getLong(0) == 0 || (newFlags & GUARD_DUP) == 0)) {
            return -UnixEmulator.EINVAL;
        }
        Guard current = get(fd);
        if ((guard == null) != (current == null) || guard == null && newGuard == null) {
            return -UnixEmulator.EINVAL;
        }
        if (current != null && (current.id != guard.getLong(0) || current.flags != flags)) {
            return -UnixEmulator.EPERM;
        }
        int given = fileFlags == null ? 0 : fileFlags.getInt(0);
        if (fileFlags != null) {
            fileFlags.setInt(0, current != null ? DarwinFileIO.FD_CLOEXEC | FD_CLOFORK : handler.isCloseOnExec(fd) ? DarwinFileIO.FD_CLOEXEC : 0);
        }
        if (newGuard == null) {
            guards.remove(fd);
        } else {
            add(fd, newGuard, newFlags);
        }
        handler.setCloseOnExec(fd, newGuard != null || (given & DarwinFileIO.FD_CLOEXEC) != 0);
        return 0;
    }

}
