package com.github.unidbg.linux.file;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.LimitedFileIO;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;

/**
 * One of the two sockets of a socketpair.
 */
public class PipedSocketIO extends SocketIO implements LimitedFileIO {

    private static final Logger log = LoggerFactory.getLogger(PipedSocketIO.class);

    private final boolean messages;
    /**
     * For SOCK_DGRAM, where a socket does not learn that the other one was closed or shut down before it writes to it.
     */
    private final boolean connectionless;
    private final SocketBuffer incoming;
    private PipedSocketIO peer;
    private boolean peerClosed;
    private boolean outputEnded; // only kept when connectionless

    /**
     * @param type SOCK_STREAM, SOCK_DGRAM or SOCK_SEQPACKET
     */
    public PipedSocketIO(int type) {
        super(AF_LOCAL, type);
        this.messages = type != SOCK_STREAM;
        this.connectionless = type == SOCK_DGRAM;
        this.incoming = new SocketBuffer(messages);
    }

    public void connectPeer(PipedSocketIO io) {
        this.peer = io;
        io.peer = this;
    }

    @Override
    public boolean hasMessages() {
        return messages;
    }

    private int error;

    @Override
    protected int takeError() {
        int error = this.error;
        this.error = 0;
        return error;
    }

    @Override
    public void close() {
        if (connectionless) {
            incoming.clear();
            peer.peerClosed = true;
            return;
        }
        if (incoming.getFirstSize() >= 0) {
            peer.error = UnixEmulator.ECONNRESET;
        }
        incoming.clear();
        incoming.end();
        peer.incoming.end();
    }

    @Override
    public int shutdown(int how) {
        if (how < SHUT_RD || how > SHUT_RDWR) {
            return -UnixEmulator.EINVAL;
        }
        if (how != SHUT_WR) {
            incoming.end();
        }
        if (how != SHUT_RD) {
            endOutput();
        }
        return 0;
    }

    private void endOutput() {
        if (connectionless) {
            outputEnded = true;
        } else {
            peer.incoming.end();
        }
    }

    @Override
    public int write(byte[] data) {
        return write(data, false);
    }

    @Override
    public int write(byte[] data, boolean dontWait) {
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(data, "write " + this));
        }
        if (messages && error != 0) {
            return -takeError();
        }
        if (outputEnded) {
            return -UnixEmulator.EPIPE;
        }
        if (connectionless && peerClosed) {
            int errno = disconnected ? UnixEmulator.ENOTCONN : UnixEmulator.ECONNREFUSED;
            disconnected = true;
            return -errno;
        }
        return peer.incoming.write(data, dontWait);
    }

    /**
     * Whether a write has told that the other socket is closed.
     */
    private boolean disconnected;

    @Override
    public boolean canWrite() {
        return peer.incoming.hasSpace() || peer.incoming.isEnded() || peerClosed || outputEnded;
    }

    @Override
    public boolean raisesSignal(int count) {
        return !messages && count == 0;
    }

    @Override
    public int sendto(byte[] data, int flags, Pointer dest_addr, int addrlen) {
        if ((flags & ~(MSG_NOSIGNAL | MSG_DONTWAIT | MSG_EOR)) != 0) {
            return super.sendto(data, flags, dest_addr, addrlen);
        }
        if (dest_addr != null && connectionless) {
            return super.sendto(data, flags, dest_addr, addrlen); // throws
        }
        if (dest_addr != null && !messages) {
            return -UnixEmulator.EISCONN;
        }
        return write(data, (flags & MSG_DONTWAIT) != 0);
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        return receive(buffer, count, 0);
    }

    @Override
    public int recvfrom(Backend backend, Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        if ((flags & ~(MSG_PEEK | MSG_TRUNC | MSG_NOSIGNAL)) != 0) {
            return super.recvfrom(backend, buf, len, flags, src_addr, addrlen);
        }
        if (addrlen != null) {
            addrlen.setInt(0, 0); // the sockets of a pair have no names
        }
        return receive(buf, len, flags);
    }

    private int receive(Pointer buffer, int count, int flags) {
        if (!incoming.canRead()) {
            throw new IllegalStateException("Nothing to read yet, and only another thread of the guest can write: call setEnableThreadDispatcher(true)");
        }
        if (incoming.getFirstSize() < 0 || messages && error != 0) {
            return -takeError();
        }
        boolean peek = (flags & MSG_PEEK) != 0;
        int length = messages ? incoming.getFirstSize() : incoming.available();
        byte[] data = incoming.read(Math.min(count, length), peek || messages);
        if (messages && !peek) {
            incoming.removeFirst();
        }
        buffer.write(0, data, 0, data.length);
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(data, "read " + this));
        }
        return messages && (flags & MSG_TRUNC) != 0 ? length : data.length;
    }

    @Override
    protected int available() {
        return incoming.available();
    }

    @Override
    public boolean canRead() {
        return incoming.canRead();
    }

    @Override
    public int getPollEvents() {
        int events = peer.incoming.hasSpace() ? POLLOUT : 0;
        if (incoming.canRead()) {
            events |= POLLIN;
        }
        if (incoming.isEnded()) {
            events |= outputEnded || peer.incoming.isEnded() && !connectionless ? POLLRDHUP | POLLHUP : POLLRDHUP;
        }
        return error == 0 ? events : events | POLLERR;
    }

    @Override
    public long getTotalInput() {
        return incoming.getTotalInput();
    }

    @Override
    public long getTotalSpace() {
        return peer.incoming.getTotalSpace();
    }

    /**
     * Only gives the family, as the sockets of a pair have no names.
     */
    @Override
    public int getsockname(Pointer addr, Pointer addrlen) {
        if (addrlen.getInt(0) >= 2) {
            addr.setShort(0, AF_LOCAL);
        }
        addrlen.setInt(0, 2);
        return 0;
    }

    @Override
    public int getpeername(Pointer addr, Pointer addrlen) {
        return getsockname(addr, addrlen);
    }

    @Override
    protected void setSendBufferSize(int size) {
        peer.incoming.setSize(size);
    }

    @Override
    protected InetSocketAddress getLocalSocketAddress() {
        throw new AbstractMethodError();
    }

    @Override
    protected int connect_ipv4(Pointer addr, int addrlen) {
        return -UnixEmulator.EISCONN;
    }

    @Override
    protected int connect_ipv6(Pointer addr, int addrlen) {
        return -UnixEmulator.EISCONN;
    }

    @Override
    public String toString() {
        return getPath();
    }
}
