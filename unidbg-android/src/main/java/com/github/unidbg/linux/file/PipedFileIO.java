package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.StatStructure;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;

/**
 * One of the ends of a pipe.
 */
abstract class PipedFileIO extends BaseAndroidFileIO implements AndroidFileIO {

    final PipeBuffer buffer;
    final int writefd;

    PipedFileIO(int oflags, PipeBuffer buffer, int writefd) {
        super(oflags);
        this.buffer = buffer;
        this.writefd = writefd;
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
    public final long lseek(long offset, int whence) {
        return -UnixEmulator.ESPIPE;
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        stat.st_dev = 0;
        stat.setSt_ino(buffer.inode);
        stat.st_mode = IO.S_IFIFO | 0600;
        stat.st_nlink = 1;
        stat.st_uid = 0;
        stat.st_gid = 0;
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
}
