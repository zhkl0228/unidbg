package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.SocketErrors;
import com.github.unidbg.unix.file.UdpChannel;
import com.sun.jna.Pointer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.StandardSocketOptions;

public class UdpSocket extends InetSocketIO implements FileIO {

    private final UdpChannel channel;

    public UdpSocket(Emulator<?> emulator) {
        this(emulator, AF_INET);
    }

    /**
     * @throws UnsupportedOperationException for AF_INET6 when the host has no IPv6
     */
    public UdpSocket(Emulator<?> emulator, short family) {
        super(family, SOCK_DGRAM, IPPROTO_UDP);
        this.channel = new UdpChannel(family != AF_INET);
        if (emulator.getSyscallHandler().isVerbose()) {
            System.out.printf("Udp opened '%s' from %s%n", this, emulator.getContext().getLRPointer());
        }
    }

    @Override
    public String toString() {
        return channel.toString();
    }

    @Override
    public void close() {
        channel.close();
    }

    @Override
    protected int bind(InetSocketAddress address) throws IOException {
        return channel.bind(address);
    }

    @Override
    protected int connect(InetSocketAddress address) throws IOException {
        return channel.connect(address);
    }

    @Override
    protected InetSocketAddress getLocalSocketAddress() throws IOException {
        return channel.getLocalAddress();
    }

    @Override
    protected InetSocketAddress getRemoteSocketAddress() throws IOException {
        return channel.getRemoteAddress();
    }

    private boolean inputEnded, outputEnded;

    /**
     * Takes effect also when it fails because there is no peer.
     */
    @Override
    public int shutdown(int how) {
        if (how < SHUT_RD || how > SHUT_RDWR) {
            return -UnixEmulator.EINVAL;
        }
        inputEnded |= how != SHUT_WR;
        outputEnded |= how != SHUT_RD;
        return channel.isConnected() ? 0 : -UnixEmulator.ENOTCONN;
    }

    private static final int MAX_DATAGRAM_SIZE = 65507;

    private boolean corked;
    private ByteArrayOutputStream pending; // what waits for the rest of its datagram, null for nothing
    private InetSocketAddress pendingAddress; // null for the peer

    @Override
    public int write(byte[] data) {
        return send(data, false, null);
    }

    @Override
    public int sendto(byte[] data, int flags, Pointer dest_addr, int addrlen) {
        if ((flags & MSG_OOB) != 0) {
            return -UnixEmulator.EOPNOTSUPP;
        }
        if ((flags & ~(IGNORED_SEND_FLAGS | MSG_MORE)) != 0) {
            return super.sendto(data, flags, dest_addr, addrlen); // throws
        }
        if (dest_addr != null && addrlen == 0) {
            return -UnixEmulator.EINVAL;
        }
        try {
            return send(data, (flags & MSG_MORE) != 0, dest_addr == null ? null : getAddress(dest_addr, dest_addr.getShort(0)));
        } catch (IOException e) {
            return -SocketErrors.getErrno(e);
        }
    }

    /**
     * @param more    whether the next send adds to the same datagram
     * @param address null for the peer
     */
    private int send(byte[] data, boolean more, InetSocketAddress address) {
        if (outputEnded) {
            return -UnixEmulator.EPIPE;
        }
        boolean waits = more || corked;
        if (pending == null && !waits) {
            return sendNow(data, address);
        }
        if (pending == null) {
            if (address == null && !channel.isConnected()) {
                return -UnixEmulator.EDESTADDRREQ;
            }
            pending = new ByteArrayOutputStream();
            pendingAddress = address;
        }
        if (pending.size() + data.length > MAX_DATAGRAM_SIZE) {
            pending = null; // all of it is lost
            return -UnixEmulator.EMSGSIZE;
        }
        pending.write(data, 0, data.length);
        return waits ? data.length : Math.min(sendPending(), data.length);
    }

    private int sendPending() {
        byte[] data = pending.toByteArray();
        pending = null;
        return sendNow(data, pendingAddress);
    }

    private int sendNow(byte[] data, InetSocketAddress address) {
        return address == null ? channel.write(data) : channel.send(data, address);
    }

    @Override
    protected void setCork(int cork) {
        corked = cork != 0;
        if (!corked && pending != null) {
            sendPending();
        }
    }

    @Override
    public boolean canRead() {
        return channel.canRead() || inputEnded;
    }

    /**
     * The end of the input is only told to a receive that waits.
     */
    @Override
    public int checkReceive(int flags) {
        return (flags & MSG_DONTWAIT) != 0 && !channel.canRead() ? -UnixEmulator.EAGAIN : super.checkReceive(flags);
    }

    @Override
    public int getPollEvents() {
        int events = super.getPollEvents();
        if (channel.hasError()) {
            events = events & ~POLLIN | POLLERR;
        }
        if (inputEnded) {
            events |= outputEnded ? POLLIN | POLLRDHUP | POLLHUP : POLLIN | POLLRDHUP;
        }
        return events;
    }

    @Override
    protected int takeError() {
        return channel.takeError();
    }

    @Override
    public boolean hasMessages() {
        return true;
    }

    /**
     * The size of the next datagram.
     */
    @Override
    protected int available() {
        return Math.max(channel.available(), 0);
    }

    @Override
    public long getTotalInput() {
        return channel.getTotalInput();
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        return receive(buffer, count, 0, null, null);
    }

    @Override
    public int recvfrom(Backend backend, Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        return receive(buf, len, flags, src_addr, addrlen);
    }

    /**
     * Reads one datagram. What does not fit into the buffer is lost.
     */
    private int receive(Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        boolean nonBlock = (oflags & IOConstants.O_NONBLOCK) != 0;
        if (inputEnded && !channel.canRead()) { // what comes nevertheless can still be received
            return nonBlock ? -UnixEmulator.EAGAIN : 0;
        }
        UdpChannel.Datagram datagram = channel.receive((flags & MSG_PEEK) != 0, nonBlock, getReceiveTimeout());
        if (datagram.getError() != 0) {
            return datagram.getError();
        }
        int size = datagram.copyTo(buf, len);
        if (src_addr != null) {
            fillAddress(datagram.getSource(), src_addr, addrlen);
        }
        return (flags & MSG_TRUNC) != 0 ? datagram.length() : size;
    }

    @Override
    protected void setSendBufferSize(int size) throws IOException {
        channel.setOption(StandardSocketOptions.SO_SNDBUF, size);
    }

    @Override
    protected void setReceiveBufferSize(int size) throws IOException {
        channel.setOption(StandardSocketOptions.SO_RCVBUF, size);
    }

    @Override
    protected void setReuseAddress(int reuseAddress) throws IOException {
        channel.setOption(StandardSocketOptions.SO_REUSEADDR, reuseAddress != 0);
    }

    @Override
    protected void setBroadcast(int broadcast) throws IOException {
        channel.setOption(StandardSocketOptions.SO_BROADCAST, broadcast != 0);
    }
}
