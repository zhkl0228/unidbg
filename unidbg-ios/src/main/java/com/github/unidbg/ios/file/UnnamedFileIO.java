package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.ios.BaseDarwinFileIO;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.file.ios.StatStructure;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.LimitedFileIO;

import java.util.Objects;

/**
 * What has no name in the file system: a socket, or one end of a pipe.
 */
abstract class UnnamedFileIO extends BaseDarwinFileIO implements LimitedFileIO {

    private static final int FIONREAD = 0x4004667f;
    private static final int FIONBIO = 0x8004667e;

    private static int lastInode;

    private final int inode = nextInode();

    private static synchronized int nextInode() {
        return ++lastInode;
    }

    UnnamedFileIO(int oflags) {
        super(oflags);
    }

    /**
     * @return whether nothing comes any more, apart from what is there already
     */
    protected abstract boolean isInputEnded();

    /**
     * @return whether a read has something to give at once, other than the end
     */
    protected abstract boolean hasInput();

    /**
     * @return whether nothing can be written any more
     */
    protected abstract boolean isOutputEnded();

    /**
     * @return whether poll tells that there is space
     */
    protected abstract boolean hasSpace();

    /**
     * @return how much there is to read, or the negative errno of FIONREAD
     */
    protected abstract int available();

    /**
     * @return type and permissions
     */
    protected abstract int getMode();

    protected abstract int getBlockSize();

    @Override
    public final int getPollEvents() {
        int input = isInputEnded() ? POLLIN | INPUT_ENDED : hasInput() ? POLLIN : 0;
        int output = isOutputEnded() ? POLLOUT | OUTPUT_ENDED : hasSpace() ? POLLOUT : 0;
        return input | output;
    }

    /**
     * For a read that did not wait, as it only does with the thread dispatcher.
     */
    protected final void checkInput() {
        if (!canRead()) {
            throw new IllegalStateException("Nothing to read yet, and only another thread of the guest can write: call setEnableThreadDispatcher(true)");
        }
    }

    @Override
    public int write(byte[] data) {
        return write(data, false);
    }

    @Override
    public boolean canWrite() {
        return true; // which it finds out when it tries
    }

    @Override
    public boolean raisesSignal(int count) {
        return true;
    }

    /**
     * Only an epoll asks.
     */
    @Override
    public final long getTotalSpace() {
        throw new UnsupportedOperationException();
    }

    @Override
    public int fcntl(Emulator<?> emulator, int cmd, long arg) {
        return cmd == F_GETPATH ? -UnixEmulator.EBADF : super.fcntl(emulator, cmd, arg);
    }

    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        switch ((int) request) {
            case FIONBIO:
                boolean nonBlock = Objects.requireNonNull(UnidbgPointer.pointer(emulator, argp)).getInt(0) != 0;
                setFlags(nonBlock ? oflags | IOConstants.O_NONBLOCK : oflags & ~IOConstants.O_NONBLOCK);
                return 0;
            case FIONREAD:
                Objects.requireNonNull(UnidbgPointer.pointer(emulator, argp)).setInt(0, available());
                return 0;
        }
        return super.ioctl(emulator, request, argp);
    }

    @Override
    public final long lseek(long offset, int whence) {
        return -UnixEmulator.ESPIPE;
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        stat.st_dev = 0;
        stat.st_mode = (short) getMode();
        stat.st_nlink = 0;
        stat.st_ino = inode;
        stat.st_uid = 0;
        stat.st_gid = 0;
        stat.setSize(available());
        stat.setBlockCount(0);
        stat.st_blksize = getBlockSize();
        stat.setLastModification(System.currentTimeMillis());
        stat.pack();
        return 0;
    }

}
