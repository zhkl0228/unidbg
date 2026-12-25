package com.github.unidbg.linux.file;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.unix.UnixEmulator;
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
    private final SocketBuffer incoming;
    private PipedSocketIO peer;

    /**
     * @param messages true for SOCK_SEQPACKET, false for SOCK_STREAM
     */
    public PipedSocketIO(boolean messages) {
        this.messages = messages;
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
        if (!incoming.chunks.isEmpty()) {
            peer.error = UnixEmulator.ECONNRESET;
        }
        while (!incoming.chunks.isEmpty()) {
            incoming.removeFirst();
        }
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
            peer.incoming.end();
        }
        return 0;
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
        return peer.incoming.write(data, dontWait);
    }

    @Override
    public boolean canWrite() {
        return peer.incoming.hasSpace() || peer.incoming.isEnded();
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
        if (incoming.chunks.isEmpty() || messages && error != 0) {
            return -takeError();
        }
        boolean peek = (flags & MSG_PEEK) != 0;
        int length = messages ? incoming.chunks.element().length() : incoming.available();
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
            events |= peer.incoming.isEnded() ? POLLRDHUP | POLLHUP : POLLRDHUP;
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
    public int getsockopt(int level, int optname, Pointer optval, Pointer optlen) {
        return level == IPPROTO_TCP ? -UnixEmulator.EOPNOTSUPP : super.getsockopt(level, optname, optval, optlen);
    }

    @Override
    public int setsockopt(int level, int optname, Pointer optval, int optlen) {
        return level == IPPROTO_TCP ? -UnixEmulator.EOPNOTSUPP : super.setsockopt(level, optname, optval, optlen);
    }

    @Override
    protected void setSendBufferSize(int size) {
        peer.incoming.setSize(size);
    }

    @Override
    protected void setReceiveBufferSize(int size) {
        // Linux takes it, and it means nothing here: the size of the send buffer is the limit
    }

    @Override
    protected void setReuseAddress(int reuseAddress) {
    }

    @Override
    protected void setKeepAlive(int keepAlive) {
    }

    @Override
    protected int getTcpNoDelay() {
        throw new AbstractMethodError();
    }

    @Override
    protected void setTcpNoDelay(int tcpNoDelay) {
        throw new AbstractMethodError();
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
