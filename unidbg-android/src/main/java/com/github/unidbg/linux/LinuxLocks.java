package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.AbstractFileIO;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.unix.BlockingSyscallHandler;
import com.github.unidbg.unix.LockCalls;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.FileLocks;
import com.github.unidbg.unix.file.FileLocks.Lock;
import com.github.unidbg.unix.struct.LockLayout;
import com.sun.jna.Pointer;

/**
 * The locks of Linux, where flock knows nothing of those of fcntl.
 */
final class LinuxLocks extends LockCalls<AndroidFileIO> {

    private static final int F_GETLK = 5;
    private static final int F_SETLK = 6;
    private static final int F_SETLKW = 7;
    private static final int F_GETLK64 = 12; // these three are for 32-bit code only
    private static final int F_SETLK64 = 13;
    private static final int F_SETLKW64 = 14;
    private static final int F_OFD_GETLK = 36;
    private static final int F_OFD_SETLK = 37;
    private static final int F_OFD_SETLKW = 38;

    private final FileLocks wholeLocks = new FileLocks(); // those of flock

    LinuxLocks(BlockingSyscallHandler<AndroidFileIO> handler, Emulator<AndroidFileIO> emulator) {
        super(handler, emulator);
    }

    @Override
    public void onClosed(AndroidFileIO file) {
        super.onClosed(file);
        wholeLocks.remove(file);
    }

    int flock(AndroidFileIO file, int operation) {
        if (file == null || isPathOnly(file)) {
            return -UnixEmulator.EBADF;
        }
        int type = operation & ~LOCK_NB;
        if (type != LOCK_SH && type != LOCK_EX && type != LOCK_UN) {
            return -UnixEmulator.EINVAL;
        }
        Inode inode = file.getInode(emulator);
        if (inode == null) {
            return 0; // a pipe or a socket, which nobody else can open
        }
        if (type == LOCK_UN) {
            wholeLocks.remove(inode, file);
            return 0;
        }
        Lock lock = new Lock(file, type == LOCK_EX, 0, Long.MAX_VALUE);
        if (wholeLocks.findConflict(inode, lock) != null) {
            wholeLocks.remove(inode, file); // the kernel gives up the one that the call is to change
        }
        return lock(wholeLocks, inode, lock, (operation & LOCK_NB) == 0 ? NO_LIMIT : NO_WAIT);
    }

    private boolean isPathOnly(AndroidFileIO file) {
        return (file.fcntl(emulator, AbstractFileIO.F_GETFL, 0) & IOConstants.O_PATH) != 0;
    }

    boolean isCommand(int cmd) {
        return cmd >= F_GETLK && cmd <= F_SETLKW || cmd >= F_GETLK64 && cmd <= F_SETLKW64 && emulator.is32Bit() || cmd >= F_OFD_GETLK && cmd <= F_OFD_SETLKW;
    }

    int fcntl(AndroidFileIO file, int cmd, Pointer pointer) {
        if (isPathOnly(file)) {
            return -UnixEmulator.EBADF;
        }
        if (pointer == null) {
            return -UnixEmulator.EFAULT;
        }
        LockLayout layout = emulator.is32Bit() && cmd < F_GETLK64 ? LockLayout.LINUX_32 : LockLayout.LINUX;
        boolean ofFile = cmd >= F_OFD_GETLK;
        boolean asks = cmd == F_GETLK || cmd == F_GETLK64 || cmd == F_OFD_GETLK;
        if (ofFile && layout.getPid(pointer) != 0 || asks && !layout.isLock(layout.getType(pointer))) {
            return -UnixEmulator.EINVAL;
        }
        Inode inode = file.getInode(emulator);
        if (inode == null) {
            if (asks) {
                layout.setUnlocked(pointer);
            }
            return 0; // a pipe or a socket, which nobody else can open
        }
        Object owner = ofFile ? file : getProcess();
        if (asks) {
            return getLock(file, inode, owner, layout, pointer);
        }
        boolean waits = cmd == F_SETLKW || cmd == F_SETLKW64 || cmd == F_OFD_SETLKW;
        return setLock(file, inode, owner, layout, pointer, waits ? NO_LIMIT : NO_WAIT);
    }

}
