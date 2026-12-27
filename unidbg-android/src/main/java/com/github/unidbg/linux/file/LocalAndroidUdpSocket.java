package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;

/**
 * A socket of AF_LOCAL and SOCK_DGRAM, over which native code also writes to the log since Android 5.0.
 */
public class LocalAndroidUdpSocket extends LocalSocket {

    private final Emulator<?> emulator;

    public LocalAndroidUdpSocket(Emulator<?> emulator) {
        super(emulator, SOCK_DGRAM);
        this.emulator = emulator;
    }

    @Override
    protected Service findService(String path) {
        return "/dev/socket/logdw".equals(path) ? new LogDaemon(emulator) : null;
    }

}
