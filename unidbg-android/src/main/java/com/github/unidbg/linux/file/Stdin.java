package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.StatStructure;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;

import java.io.IOException;
import java.util.Arrays;

public class Stdin extends BaseAndroidFileIO implements AndroidFileIO {

    public Stdin(int oflags) {
        super(oflags);

        stdio = true;
    }

    @Override
    public void close() {
    }

    @Override
    public int write(byte[] data) {
        throw new AbstractMethodError(new String(data));
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        try {
            byte[] data = new byte[count];
            int read = System.in.read(data, 0, count);
            if (read <= 0) {
                return read;
            }

            buffer.write(0, Arrays.copyOf(data, read), 0, read);
            return read;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        return fstat(stat);
    }

    static final String TERMINAL = "/dev/pts/0";

    /**
     * What stdin, stdout and stderr are.
     */
    static int fstat(StatStructure stat) {
        stat.st_mode = IO.S_IFCHR | 0620;
        stat.st_nlink = 1;
        stat.st_rdev = 0x8800;
        stat.st_blksize = 0x400;
        stat.pack();
        return 0;
    }

    @Override
    public long lseek(long offset, int whence) {
        return -UnixEmulator.ESPIPE;
    }

    @Override
    public String getPath() {
        return TERMINAL;
    }

    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        return 0;
    }

    @Override
    public int getdents64(Pointer dirp, int size) {
        throw new UnsupportedOperationException();
    }

    @Override
    public String toString() {
        return "stdin";
    }
}
