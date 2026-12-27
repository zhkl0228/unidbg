package com.github.unidbg.file.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;

/**
 * A kqueue or a semaphore, whose descriptor is for calls of their own: neither can be read or written, or be set not to wait.
 */
public abstract class DatalessFileIO extends NamelessFileIO {

    protected DatalessFileIO(int oflags) {
        super(oflags);
    }

    @Override
    public int fcntl(Emulator<?> emulator, int cmd, long arg) {
        return cmd == F_SETFL ? -UnixEmulator.ENOTTY : super.fcntl(emulator, cmd, arg);
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        return -UnixEmulator.ENXIO;
    }

    @Override
    public int write(byte[] data) {
        return (oflags & IOConstants.O_ACCMODE) == IOConstants.O_RDONLY ? -UnixEmulator.EBADF : -UnixEmulator.ENXIO;
    }

}
