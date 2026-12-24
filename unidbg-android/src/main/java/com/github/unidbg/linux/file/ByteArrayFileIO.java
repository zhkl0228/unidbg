package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.StatStructure;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;

public class ByteArrayFileIO extends BaseAndroidFileIO {

    private static final Logger log = LoggerFactory.getLogger(ByteArrayFileIO.class);

    protected byte[] bytes;
    protected final String path;

    public ByteArrayFileIO(int oflags, String path, byte[] bytes) {
        super(oflags);
        this.path = path;
        this.bytes = bytes;
    }

    private int pos;

    @Override
    public void close() {
        pos = 0;
    }

    /**
     * What is written stays in memory, the array that was given to the constructor is not changed.
     */
    @Override
    public int write(byte[] data) {
        if ((oflags & IOConstants.O_ACCMODE) == IOConstants.O_RDONLY) {
            return -UnixEmulator.EBADF;
        }
        if ((oflags & IOConstants.O_APPEND) != 0) {
            pos = bytes.length;
        }
        bytes = Arrays.copyOf(bytes, Math.max(bytes.length, pos + data.length));
        System.arraycopy(data, 0, bytes, pos, data.length);
        pos += data.length;
        return data.length;
    }

    @Override
    public int pread(Backend backend, Pointer buffer, int count, long offset) {
        int pos = this.pos;
        try {
            this.pos = (int) offset;
            return read(backend, buffer, count);
        } finally {
            this.pos = pos;
        }
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        if (pos >= bytes.length) {
            return 0;
        }

        int remain = bytes.length - pos;
        if (count > remain) {
            count = remain;
        }
        buffer.write(0, bytes, pos, count);
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(Arrays.copyOfRange(bytes, pos, pos + count), "read path=" + path + ", fp=" + pos + ", _count=" + count + ", length=" + bytes.length + ", buffer=" + buffer));
        }
        pos += count;

        return count;
    }

    @Override
    public int lseek(int offset, int whence) {
        int start;
        switch (whence) {
            case SEEK_SET:
                start = 0;
                break;
            case SEEK_CUR:
                start = pos;
                break;
            case SEEK_END:
                start = bytes.length;
                break;
            default:
                return super.lseek(offset, whence);
        }
        if (start + offset < 0) {
            return -UnixEmulator.EINVAL;
        }
        pos = start + offset;
        return pos;
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        stat.st_dev = 1;
        stat.st_mode = IO.S_IFREG;
        stat.st_uid = 0;
        stat.st_gid = 0;
        stat.st_size = bytes.length;
        stat.st_blksize = emulator.getPageAlign();
        stat.st_blocks = ((bytes.length + emulator.getPageAlign() - 1) / emulator.getPageAlign());
        stat.st_ino = 1;
        stat.setLastModification(System.currentTimeMillis());
        stat.pack();
        return 0;
    }

    @Override
    protected byte[] getMmapData(long addr, int offset, int length) {
        int end = Math.min(offset + length, bytes.length); // what follows it in the last page is zero
        return offset < end ? Arrays.copyOfRange(bytes, offset, end) : new byte[0];
    }

    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        return request == TCGETS ? -UnixEmulator.ENOTTY : 0;
    }

    @Override
    public String toString() {
        return path;
    }

    @Override
    public int ftruncate(int length) {
        if ((oflags & IOConstants.O_ACCMODE) == IOConstants.O_RDONLY) {
            return -UnixEmulator.EINVAL;
        }
        bytes = Arrays.copyOf(bytes, length);
        return 0;
    }

}
