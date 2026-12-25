package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.FileIO;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;

public abstract class LocalUdpSocket extends SocketIO implements FileIO {

    private static final Logger log = LoggerFactory.getLogger(LocalUdpSocket.class);

    protected interface UdpHandler {
        void handle(byte[] request) throws IOException;
    }

    protected final Emulator<?> emulator;

    protected LocalUdpSocket(Emulator<?> emulator) {
        super(2048, 4096);
        this.emulator = emulator;
    }

    protected UdpHandler handler;

    @Override
    public void close() {
        handler = null;
    }

    @Override
    public int getPendingError() {
        return 0;
    }

    @Override
    public long getTotalInput() {
        return 0; // there never is any
    }

    @Override
    public long getTotalSpace() {
        return 0; // there always is some
    }

    @Override
    public boolean hasMessages() {
        return true;
    }

    @Override
    protected int send(byte[] data, boolean dontWait, Pointer dest_addr, int addrlen) {
        if (dest_addr != null) {
            throw new AbstractMethodError(getClass().getName() + ": dest_addr=" + dest_addr + ", addrlen=" + addrlen);
        }
        try {
            handler.handle(data);
            return data.length;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    protected int receive(Pointer buf, int len, boolean peek, Pointer src_addr, Pointer addrlen) {
        throw new AbstractMethodError(getClass().getName());
    }

    protected abstract int connect(String path);

    @Override
    public int connect(Pointer addr, int addrlen) {
        short sa_family = getFamily(addr);
        if (sa_family != AF_LOCAL) {
            throw new UnsupportedOperationException("sa_family=" + sa_family);
        }

        String path = addr.getString(2);
        log.debug("connect sa_family={}, path={}", sa_family, path);

        return connect(path);
    }

    @Override
    protected boolean isConnected() {
        return handler != null;
    }

    @Override
    protected boolean isInputEnded() {
        return false;
    }

    @Override
    protected boolean hasInput() {
        return canRead();
    }

    @Override
    protected boolean isOutputEnded() {
        return false;
    }

    @Override
    protected boolean hasSpace() {
        return true;
    }

    @Override
    protected int available() {
        throw new AbstractMethodError(getClass().getName());
    }

    @Override
    protected void endInput() {
        throw new AbstractMethodError(getClass().getName());
    }

    @Override
    protected void endOutput() {
        throw new AbstractMethodError(getClass().getName());
    }

    @Override
    protected int takeError() {
        return 0;
    }

}
