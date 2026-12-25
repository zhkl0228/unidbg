package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.ios.BaseDarwinFileIO;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.file.ios.StatStructure;
import com.github.unidbg.unix.IO;
import com.sun.jna.Pointer;

import java.util.Arrays;

public class ByteArrayFileIO extends BaseDarwinFileIO {

    protected byte[] bytes;
    protected final String path;

    public ByteArrayFileIO(int oflags, String path, byte[] bytes) {
        super(oflags);
        this.path = path;
        this.bytes = bytes;
    }

    private int pos;

    @Override
    public void onOpen(Emulator<?> emulator) {
        if ((oflags & IOConstants.O_ACCMODE) != IOConstants.O_RDONLY && (oflags & IOConstants.O_TRUNC) != 0) {
            bytes = new byte[0];
        }
    }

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
            throw new UnsupportedOperationException(path + " is open for reading only");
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
    public int read(Backend backend, Pointer buffer, int count) {
        if (pos >= bytes.length) {
            return 0;
        }

        int remain = bytes.length - pos;
        if (count > remain) {
            count = remain;
        }
        buffer.write(0, bytes, pos, count);
        pos += count;
        return count;
    }

    @Override
    public long lseek(long offset, int whence) {
        switch (whence) {
            case SEEK_SET:
                pos = Math.toIntExact(offset);
                return pos;
            case SEEK_CUR:
                pos = Math.toIntExact(pos + offset);
                return pos;
            case SEEK_END:
                pos = Math.toIntExact(bytes.length + offset);
                return pos;
        }
        return super.lseek(offset, whence);
    }

    @Override
    protected byte[] getMmapData(long addr, long offset, int length) {
        int end = (int) Math.min(offset + length, bytes.length); // what follows it in the last page is zero
        return offset < end ? Arrays.copyOfRange(bytes, (int) offset, end) : new byte[0];
    }

    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        return 0;
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        int blockSize = emulator.getPageAlign();
        stat.st_dev = 1;
        stat.st_mode = (short) (IO.S_IFREG | 0x777);
        stat.setSize(bytes.length);
        stat.setBlockCount(bytes.length / blockSize);
        stat.st_blksize = blockSize;
        stat.st_ino = 7;
        stat.st_uid = 0;
        stat.st_gid = 0;
        stat.setLastModification(System.currentTimeMillis());
        stat.pack();
        return 0;
    }

    @Override
    public String toString() {
        return path;
    }

    @Override
    public String getPath() {
        return path;
    }

}
