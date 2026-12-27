package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.StatStructure;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.linux.syscall.Credentials;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.LimitedFileIO;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * An end of a pipe, or both for one with a name that is open with O_RDWR.
 */
public class PipedFileIO extends BaseAndroidFileIO implements LimitedFileIO {

    private static final Logger log = LoggerFactory.getLogger(PipedFileIO.class);

    final PipeBuffer buffer;
    final boolean reads;
    final boolean writes;

    /**
     * @param oflags O_RDONLY, O_WRONLY or O_RDWR. With O_PATH it is neither read nor written.
     */
    public PipedFileIO(int oflags, PipeBuffer buffer) {
        super(oflags);
        this.buffer = buffer;
        int mode = oflags & (IOConstants.O_ACCMODE | IOConstants.O_PATH);
        this.reads = mode == IOConstants.O_RDONLY || mode == IOConstants.O_RDWR;
        this.writes = mode == IOConstants.O_WRONLY || mode == IOConstants.O_RDWR;
    }

    @Override
    public void onOpen(Emulator<?> emulator) {
        buffer.open(reads, writes);
    }

    @Override
    public void close() {
        buffer.close(reads, writes);
        if (!buffer.hasReader() && !buffer.hasWriter()) {
            buffer.reset();
        }
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        if (!reads) {
            return -UnixEmulator.EBADF;
        }
        if (count == 0) {
            return 0;
        }
        byte[] data = this.buffer.read(count, false);
        buffer.write(0, data, 0, data.length);
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(data, "read " + this));
        }
        return data.length;
    }

    @Override
    public int write(byte[] data) {
        return write(data, false);
    }

    @Override
    public int write(byte[] data, boolean dontWait) {
        if (!writes) {
            return -UnixEmulator.EBADF;
        }
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(data, "write " + this));
        }
        return buffer.write(data, dontWait);
    }

    @Override
    public boolean canRead() {
        return !reads || buffer.canRead();
    }

    @Override
    public boolean canWrite() {
        return !writes || buffer.hasSpace() || !buffer.hasReader();
    }

    @Override
    public boolean raisesSignal(int count) {
        return true;
    }

    /**
     * @return whether a poll tells that nobody writes any more
     */
    boolean isEnded() {
        return !buffer.hasWriter();
    }

    @Override
    public int getPollEvents() {
        int input = reads ? (buffer.available() > 0 ? POLLIN : 0) | (isEnded() ? POLLHUP : 0) : 0;
        int output = writes ? (buffer.hasSpace() ? POLLOUT : 0) | (buffer.hasReader() ? 0 : POLLERR) : 0;
        return input | output;
    }

    @Override
    public long getTotalInput() {
        return reads ? buffer.getTotalInput() : 0;
    }

    @Override
    public long getTotalSpace() {
        return writes ? buffer.getTotalSpace() : 0;
    }

    private static final int F_SETPIPE_SZ = 1031;
    private static final int F_GETPIPE_SZ = 1032;

    @Override
    public int fcntl(Emulator<?> emulator, int cmd, long arg) {
        switch (cmd) {
            case F_SETPIPE_SZ:
                return buffer.setSize((int) arg);
            case F_GETPIPE_SZ:
                return buffer.getSize();
            default:
                return super.fcntl(emulator, cmd, arg);
        }
    }

    @Override
    protected int available() {
        return buffer.available();
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        stat.st_dev = 0;
        stat.setSt_ino(buffer.inode);
        stat.st_mode = IO.S_IFIFO | 0600;
        stat.st_nlink = 1;
        Credentials credentials = ((AndroidSyscallHandler) emulator.getSyscallHandler()).getCredentials();
        stat.st_uid = credentials.getFileUid();
        stat.st_gid = credentials.getFileGid();
        stat.st_rdev = 0;
        stat.st_size = 0;
        stat.st_blksize = emulator.getPageSize();
        stat.st_blocks = 0;
        stat.pack();
        return 0;
    }

    @Override
    public int fallocate(int mode, long offset, long length) {
        return -UnixEmulator.ESPIPE;
    }

    @Override
    public String getPath() {
        return "pipe:[" + buffer.inode + "]";
    }

    @Override
    public String toString() {
        return getPath() + (writes ? reads ? " (both ends)" : " (to write)" : " (to read)");
    }
}
