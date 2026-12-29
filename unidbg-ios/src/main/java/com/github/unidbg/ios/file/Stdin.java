package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.ios.BaseDarwinFileIO;
import com.github.unidbg.file.ios.DarwinVolume;
import com.github.unidbg.file.ios.PathLimits;
import com.github.unidbg.file.ios.StatStructure;
import com.github.unidbg.ios.kevent.KEventSource;
import com.github.unidbg.ios.struct.kernel.StatFS;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.IO;
import com.sun.jna.Pointer;

import java.io.IOException;
import java.util.Objects;

public class Stdin extends BaseDarwinFileIO implements KEventSource {

    /** The number of the first terminal. */
    static final int TERMINAL = 0x10000000;

    private static final int OUTPUT_SPACE = 1019; // of a terminal that has nothing to print

    private long totalRead;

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
                return 0; // the end
            }
            totalRead += read;
            buffer.write(0, data, 0, read);
            return read;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * A terminal ignores the low water mark. At the end of the input there never is any: only a read tells of it.
     */
    @Override
    public boolean hasInput(long lowWaterMark) {
        return getInputSize() > 0;
    }

    @Override
    public boolean hasSpace(long lowWaterMark) {
        return true;
    }

    @Override
    public long getInputSize() {
        try {
            return System.in.available();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public long getOutputSpace() {
        return OUTPUT_SPACE;
    }

    @Override
    public int getPendingError() {
        return 0;
    }

    @Override
    public long getTotalInput() {
        return totalRead + getInputSize();
    }

    @Override
    public long getTotalSpace() {
        return 0; // there always is some
    }

    private static final int FIODTYPE = 0x4004667a; /* get d_flags type part */
    private static final int D_TTY = 3;

    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        return controlTerminal(emulator, request, argp);
    }

    /**
     * What stdin, stdout and stderr answer, the later systems ask with FIODTYPE whether a file is a terminal.
     */
    static int controlTerminal(Emulator<?> emulator, long request, long argp) {
        if (request == FIODTYPE) {
            Objects.requireNonNull(UnidbgPointer.pointer(emulator, argp)).setInt(0, D_TTY);
        }
        return 0;
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        return statDevice(emulator, stat, TERMINAL);
    }

    @Override
    public long lseek(long offset, int whence) {
        return -UnixEmulator.ESPIPE;
    }

    @Override
    public PathLimits getPathLimits() {
        return PathLimits.DEVICE;
    }

    @Override
    public String getPath() {
        return IO.STDIN;
    }

    @Override
    public int fstatfs(StatFS statFS) {
        DarwinVolume.DEVICES.stat(statFS);
        return 0;
    }

    @Override
    public String toString() {
        return "stdin";
    }

}
