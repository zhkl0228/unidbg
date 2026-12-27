package com.github.unidbg.unix;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.AbstractFileIO;
import com.github.unidbg.file.BaseInode;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.unix.file.FileLocks;
import com.github.unidbg.unix.file.FileLocks.Lock;
import com.github.unidbg.unix.struct.LockLayout;
import com.github.unidbg.unix.thread.ReadWaiter;
import com.sun.jna.Pointer;

/**
 * The calls that lock files. A lock of flock and one of F_OFD_SETLK are of the open file: another descriptor of the process has
 * them too when it comes from dup, and is kept out when it does not. One of F_SETLK is of the process, of which there is only one.
 */
public abstract class LockCalls<T extends NewFileIO> {

    protected static final int LOCK_SH = 1;
    protected static final int LOCK_EX = 2;
    protected static final int LOCK_NB = 4;
    protected static final int LOCK_UN = 8;

    protected static final long NO_WAIT = -1;
    protected static final long NO_LIMIT = 0;

    private static final int O_RDONLY = 0;
    private static final int O_WRONLY = 1;
    private static final int O_ACCMODE = 3;

    /**
     * Who has the locks of F_SETLK.
     */
    protected final Object process = this;

    protected final Emulator<T> emulator;
    private final BlockingSyscallHandler<T> handler;
    /**
     * Those of fcntl, and of flock when these keep each other out.
     */
    protected final FileLocks locks = new FileLocks();

    protected LockCalls(BlockingSyscallHandler<T> handler, Emulator<T> emulator) {
        this.handler = handler;
        this.emulator = emulator;
    }

    /**
     * A descriptor of a file is closed, with which the process loses the locks that it has on the file.
     */
    public final void onDescriptorClosed(T file) {
        BaseInode inode = file.getInode(emulator);
        if (inode != null) {
            locks.remove(inode, process);
        }
    }

    /**
     * The last descriptor of an open file is closed.
     */
    public void onClosed(T file) {
        locks.remove(file);
    }

    /**
     * @param waitMillis how long to wait for others to unlock it, or NO_WAIT or NO_LIMIT
     */
    protected final int lock(FileLocks locks, BaseInode inode, Lock lock, long waitMillis) {
        if (locks.findConflict(inode, lock) == null) {
            locks.add(inode, lock);
            return 0;
        }
        if (waitMillis == NO_WAIT) {
            return handler.failWithoutWaiting(emulator);
        }
        if (!handler.canWait(emulator)) {
            throw new IllegalStateException("Only another thread of the guest can unlock the file: call setEnableThreadDispatcher(true)");
        }
        return BlockingSyscallHandler.waitFor(emulator, new ReadWaiter(() -> locks.findConflict(inode, lock) == null, () -> {
            locks.add(inode, lock);
            return 0;
        }, waitMillis, UnixEmulator.ETIMEDOUT));
    }

    private static long getBase(FileIO file, int whence) {
        long position = file.lseek(0, FileIO.SEEK_CUR);
        if (whence == FileIO.SEEK_CUR) {
            return position;
        }
        long size = file.lseek(0, FileIO.SEEK_END);
        file.lseek(position, FileIO.SEEK_SET);
        return size;
    }

    private interface RangeCall {
        int call(long start, long end);
    }

    private static int withRange(FileIO file, LockLayout layout, Pointer flock, RangeCall call) {
        int whence = layout.getWhence(flock);
        if (whence < FileIO.SEEK_SET || whence > FileIO.SEEK_END) {
            return -UnixEmulator.EINVAL;
        }
        long start = (whence == FileIO.SEEK_SET ? 0 : getBase(file, whence)) + layout.getStart(flock);
        long length = layout.getLength(flock);
        long end = length == 0 ? Long.MAX_VALUE : start + length - 1;
        if (length < 0) { // the bytes before
            end = start - 1;
            start += length;
        }
        if (start < 0) {
            return -UnixEmulator.EINVAL;
        }
        return end < start ? -UnixEmulator.EOVERFLOW : call.call(start, end);
    }

    /**
     * Makes a F_SETLK, F_SETLKW, F_OFD_SETLK or F_OFD_SETLKW.
     *
     * @param owner the process or the open file
     */
    protected final int setLock(T file, BaseInode inode, Object owner, LockLayout layout, Pointer flock, long waitMillis) {
        int type = layout.getType(flock);
        return withRange(file, layout, flock, (start, end) -> {
            if (type == LockLayout.F_UNLCK) {
                locks.remove(inode, owner, start, end);
                return 0;
            }
            if (!layout.isLock(type)) {
                return -UnixEmulator.EINVAL;
            }
            boolean exclusive = layout.isExclusive(type);
            int mode = file.fcntl(emulator, AbstractFileIO.F_GETFL, 0) & O_ACCMODE;
            if (mode == (exclusive ? O_RDONLY : O_WRONLY)) {
                return -UnixEmulator.EBADF;
            }
            return lock(locks, inode, new Lock(owner, exclusive, start, end), waitMillis);
        });
    }

    /**
     * Makes a F_GETLK or F_OFD_GETLK, which tells what would be in the way of a lock.
     */
    protected final int getLock(T file, BaseInode inode, Object owner, LockLayout layout, Pointer flock) {
        int type = layout.getType(flock);
        if (!layout.isLock(type) && type != LockLayout.F_UNLCK) {
            return -UnixEmulator.EINVAL;
        }
        return withRange(file, layout, flock, (start, end) -> {
            Lock conflict = locks.findConflict(inode, new Lock(owner, layout.isExclusive(type), start, end));
            if (conflict == null) {
                layout.setUnlocked(flock);
            } else {
                layout.setLock(flock, conflict.isExclusive(), conflict.getStart(), conflict.getLength(), conflict.getOwner() == process ? emulator.getPid() : -1);
            }
            return 0;
        });
    }

}
