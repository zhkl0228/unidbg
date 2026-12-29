package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Pointer;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.function.ToIntFunction;

/**
 * The descriptors that only those may close who know the guard. What a device answers was sampled with iOS 7.1.2, which kills a
 * process that closes one without it: here it is closed.
 */
final class DescriptorGuards {

    private static final int GUARD_DUP = 1 << 1; // which every guard has to have
    private static final int GUARD_ALL = 0xf;
    private static final int GUARD_WRITE = 1 << 4; // which came with the calls to write, in iOS 8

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
    private final Emulator<DarwinFileIO> emulator;
    private final Map<Integer, DarwinFileIO> files;
    private final Map<Integer, Guard> guards = new HashMap<>();
    private final Set<DarwinFileIO> confined = new HashSet<>();

    DescriptorGuards(DarwinSyscallHandler handler, Emulator<DarwinFileIO> emulator, Map<Integer, DarwinFileIO> files) {
        this.handler = handler;
        this.emulator = emulator;
        this.files = files;
    }

    /**
     * @return gives this back what the current process has now
     */
    Runnable save() {
        Map<Integer, Guard> guards = new HashMap<>(this.guards);
        return () -> {
            this.guards.clear();
            this.guards.putAll(guards);
        };
    }

    /**
     * @return whether a child does not get the descriptor
     */
    boolean isForProcess(int fd) {
        return get(fd) != null || confined.contains(files.get(fd));
    }

    void addTo(Map<String, Syscall> calls) {
        calls.put("guarded_open_np", (emulator, arguments) -> open(arguments, path -> handler.open(this.emulator, path, arguments.getInt(3), arguments.getInt(4))));
        calls.put("guarded_open_dprotected_np", (emulator, arguments) -> open(arguments, path ->
                handler.openProtected(this.emulator, path, arguments.getInt(3), arguments.getInt(4), arguments.getInt(6))));
        calls.put("guarded_close_np", (emulator, arguments) -> withGuard(arguments, file -> handler.close(emulator, arguments.getInt(0))));
        calls.put("guarded_kqueue_np", (emulator, arguments) -> {
            Pointer guard = arguments.getPointer(0);
            int flags = arguments.getInt(1);
            return isInvalid(guard, flags) ? -UnixEmulator.EINVAL : add(handler.kqueue(emulator), guard, flags);
        });
        calls.put("change_fdguard_np", (emulator, arguments) ->
                change(arguments.getInt(0), arguments.getOptionalPointer(1), arguments.getInt(2), arguments.getOptionalPointer(3), arguments.getInt(4), arguments.getOptionalPointer(5)));
        calls.put("guarded_write_np", (emulator, arguments) -> withGuardToWrite(arguments, file ->
                handler.write(emulator, file, arguments.getPointer(2).getByteArray(0, arguments.getInt(3)))));
        calls.put("guarded_pwrite_np", (emulator, arguments) -> withGuardToWrite(arguments, file ->
                handler.pwrite(emulator, file, arguments.getPointer(2).getByteArray(0, arguments.getInt(3)), arguments.getWide(4, 4))));
        calls.put("guarded_writev_np", (emulator, arguments) -> !DarwinSyscallHandler.isBufferCount(arguments.getInt(3)) ? -UnixEmulator.EINVAL : withGuardToWrite(arguments, file ->
                handler.write(emulator, file, DarwinSyscallHandler.gather(emulator, arguments.getPointer(2), arguments.getInt(3)))));
    }

    /**
     * The arguments are the path, the guard, its flags and those to open the file with.
     */
    private int open(Arguments arguments, ToIntFunction<String> opener) {
        Pointer guard = arguments.getPointer(1);
        int flags = arguments.getInt(2);
        if (isInvalid(guard, flags) || (arguments.getInt(3) & IOConstants.O_CLOEXEC) == 0) {
            return -UnixEmulator.EINVAL;
        }
        int fd = handler.withPath(emulator, DarwinSyscallHandler.AT_FDCWD, 0, opener);
        return fd < 0 ? fd : add(fd, guard, flags);
    }

    /**
     * The arguments are the descriptor and the guard, then others.
     */
    private int withGuard(Arguments arguments, ToIntFunction<DarwinFileIO> call) {
        int fd = arguments.getInt(0);
        int error = check(fd, arguments.getPointer(1));
        return error == 0 ? call.applyAsInt(files.get(fd)) : error;
    }

    private int withGuardToWrite(Arguments arguments, ToIntFunction<DarwinFileIO> call) {
        return withGuard(arguments, file -> FileCalls.getAccessMode(emulator, file) == IOConstants.O_RDONLY ? -UnixEmulator.EBADF : call.applyAsInt(file));
    }

    /**
     * Has the file stay in this process, as SQLite of newer systems asks for.
     *
     * @return 0 or the negative errno
     */
    int confine(DarwinFileIO file, boolean confine) {
        if (!confine) {
            return -UnixEmulator.EPERM; // that is for good
        }
        if (!confined.contains(file) && files.values().stream().filter(other -> other == file).count() != 1) {
            return -UnixEmulator.EAGAIN;
        }
        confined.add(file);
        return 0;
    }

    boolean isConfined(DarwinFileIO file) {
        return confined.contains(file);
    }

    void onClosed(DarwinFileIO file) {
        confined.remove(file);
    }

    private Guard get(int fd) {
        Guard guard = guards.get(fd);
        return guard == null || guard.file != files.get(fd) ? null : guard; // else the descriptor is another one now
    }

    /**
     * @param guard an id of 64 bits
     */
    private boolean isInvalid(Pointer guard, int flags) {
        int known = GUARD_ALL | (DarwinSyscallHandler.getKernelVersion(emulator) >= 8 ? GUARD_WRITE : 0);
        return guard.getLong(0) == 0 || (flags & GUARD_DUP) == 0 || (flags & ~known) != 0;
    }

    /**
     * @return the descriptor
     */
    private int add(int fd, Pointer guard, int flags) {
        guards.put(fd, new Guard(files.get(fd), guard.getLong(0), flags));
        return fd;
    }

    /**
     * @return 0 when the guard is the one of the descriptor, or the negative errno
     */
    private int check(int fd, Pointer guard) {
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
    private int change(int fd, Pointer guard, int flags, Pointer newGuard, int newFlags, Pointer fileFlags) {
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
