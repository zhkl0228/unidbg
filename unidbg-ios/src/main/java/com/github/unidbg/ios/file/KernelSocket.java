package com.github.unidbg.ios.file;

import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.DataQueue;
import com.sun.jna.Pointer;

/**
 * A socket whose other end is the kernel, which answers a message at once.
 */
abstract class KernelSocket extends SocketIO {

    private final DataQueue incoming = new DataQueue();
    private boolean inputEnded;
    private long totalReceived;

    KernelSocket(int sendBufferSize, int receiveBufferSize) {
        super(sendBufferSize, receiveBufferSize);
    }

    protected final void answer(byte[] message) {
        incoming.add(message, 0, message.length);
        totalReceived++;
    }

    @Override
    public boolean hasMessages() {
        return true;
    }

    @Override
    protected int receive(Pointer buf, int len, boolean peek, Pointer src_addr, Pointer addrlen) {
        if (!isConnected()) {
            return -UnixEmulator.ENOTCONN;
        }
        checkInput();
        if (incoming.count() == 0) {
            return 0; // the end
        }
        int size = incoming.getFirstSize();
        byte[] data = incoming.read(Math.min(len, size), true);
        buf.write(0, data, 0, data.length);
        if (!peek) {
            incoming.removeFirst();
        }
        return size;
    }

    @Override
    public int getPendingError() {
        return 0;
    }

    @Override
    public long getTotalInput() {
        return totalReceived;
    }

    @Override
    public long getTotalSpace() {
        return 0; // there always is some
    }

    @Override
    public boolean canRead() {
        return inputEnded || isClosed() || hasInput();
    }

    @Override
    protected boolean hasInput() {
        return !isConnected() || incoming.count() > 0; // a read without a connection has an error to give
    }

    @Override
    protected int available() {
        return incoming.available();
    }

    @Override
    protected int getNextSize() {
        return Math.max(incoming.getFirstSize(), 0);
    }

    @Override
    protected boolean hasSpace() {
        return isConnected();
    }

    @Override
    protected boolean isInputEnded() {
        return inputEnded;
    }

    @Override
    protected boolean isOutputEnded() {
        return false;
    }

    @Override
    protected void endInput() {
        incoming.clear();
        inputEnded = true;
    }

    @Override
    protected void endOutput() {
        throw new UnsupportedOperationException("shutdown " + this);
    }

    @Override
    protected int takeError() {
        return 0;
    }

    @Override
    public String toString() {
        return getClass().getSimpleName() + "@" + Integer.toHexString(hashCode());
    }

}
