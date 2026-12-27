package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.file.ios.BaseDarwinFileIO;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.PathLimits;
import com.github.unidbg.file.ios.StatStructure;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;

public class DriverFileIO extends BaseDarwinFileIO implements NewFileIO, DarwinFileIO {

    public static DriverFileIO create(Emulator<?> emulator, int oflags, String pathname) {
        if ("/dev/urandom".equals(pathname) || "/dev/random".equals(pathname) || "/dev/srandom".equals(pathname)) {
            return new RandomFileIO(emulator, pathname);
        }
        if ("/dev/null".equals(pathname)) {
            return new DriverFileIO(emulator, oflags, pathname);
        }
        return null;
    }

    private final String path;

    @SuppressWarnings("unused")
    DriverFileIO(Emulator<?> emulator, int oflags, String path) {
        super(oflags);
        this.path = path;
    }

    @Override
    public void close() {
    }

    @Override
    protected int getMmapError() {
        return -UnixEmulator.ENODEV;
    }

    @Override
    public int write(byte[] data) {
        return data.length;
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        return 0;
    }

    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        return super.ioctl(emulator, request, argp);
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        return statDevice(emulator, stat, getDevice());
    }

    /**
     * @return the major number in the upper eight bits, and the minor one
     */
    int getDevice() {
        return 0x3000002;
    }

    @Override
    protected vtype getType(Emulator<?> emulator) {
        return vtype.VCHR;
    }

    @Override
    public PathLimits getPathLimits() {
        return PathLimits.DEVICE;
    }

    @Override
    public String getPath() {
        return path;
    }

    @Override
    public String toString() {
        return path;
    }
}
