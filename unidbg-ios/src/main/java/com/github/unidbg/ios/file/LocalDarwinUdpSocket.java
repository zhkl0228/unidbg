package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.unix.UnixEmulator;

public class LocalDarwinUdpSocket extends LocalUdpSocket {

    public LocalDarwinUdpSocket(Emulator<?> emulator) {
        super(emulator);
    }

    @Override
    protected int connect(String path) {
        emulator.getMemory().setErrno(UnixEmulator.EPERM);
        return -1;
    }

}
