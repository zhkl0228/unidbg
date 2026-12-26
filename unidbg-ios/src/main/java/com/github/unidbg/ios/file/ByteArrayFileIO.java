package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.ios.BaseDarwinFileIO;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.file.ios.RegularFileIO;
import com.github.unidbg.file.ios.StatStructure;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;

import java.util.Arrays;

public class ByteArrayFileIO extends BaseDarwinFileIO implements RegularFileIO {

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
        if (isWritable() && (oflags & IOConstants.O_TRUNC) != 0) {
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
        if (!isWritable()) {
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
        long position = getOffset(pos, getLength(), offset, whence);
        if (position >= 0) {
            pos = Math.toIntExact(position);
        }
        return position;
    }

    @Override
    public long getLength() {
        return bytes.length;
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
        getInode(emulator).stat(stat, path, IO.S_IFREG, 1, bytes.length);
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
