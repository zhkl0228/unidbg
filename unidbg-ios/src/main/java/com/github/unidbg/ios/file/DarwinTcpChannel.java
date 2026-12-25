package com.github.unidbg.ios.file;

import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.SocketErrors;
import com.github.unidbg.unix.file.TcpChannel;

import java.io.IOException;
import java.nio.channels.SocketChannel;

/**
 * Where a TCP socket of Darwin behaves in another way than one of Linux. In short, one that is over stays that way: no
 * other connection can be made with it, and an error is still there after a write that failed.
 */
class DarwinTcpChannel extends TcpChannel {

    DarwinTcpChannel() {
    }

    private DarwinTcpChannel(TcpChannel listener, SocketChannel channel) throws IOException {
        super(listener, channel);
    }

    @Override
    protected TcpChannel createAccepted(SocketChannel channel) throws IOException {
        return new DarwinTcpChannel(this, channel);
    }

    @Override
    protected int connectListening() {
        return -UnixEmulator.EOPNOTSUPP;
    }

    @Override
    protected int connectAgain() {
        return -UnixEmulator.EISCONN; // however it ended, which SO_ERROR tells
    }

    @Override
    protected void onConnectFailureTold() {
    }

    @Override
    protected void onConnectCancelled() {
        onDisconnected();
    }

    @Override
    protected boolean isWriteWaitingForConnection() {
        return false;
    }

    @Override
    protected int checkWrite() {
        if (isOutputEnded()) {
            return -UnixEmulator.EPIPE;
        }
        return isConnected() ? 0 : -UnixEmulator.ENOTCONN;
    }

    @Override
    protected int onWriteFailed(IOException e, int written) {
        int errno = SocketErrors.getErrno(e);
        setError(errno == UnixEmulator.EPIPE ? UnixEmulator.ECONNRESET : errno); // Linux has told of the reset before
        return -UnixEmulator.EPIPE;
    }

    @Override
    protected boolean isEndBeforeError() {
        return false;
    }

    final void endInput() {
        discardInput();
    }

    final void endOutput() {
        shutdown(SHUT_WR);
    }

}
