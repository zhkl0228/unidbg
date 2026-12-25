package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.unix.file.SocketErrors;
import com.github.unidbg.unix.file.UdpChannel;
import com.sun.jna.Pointer;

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
        super(family);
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

    @Override
    public int write(byte[] data) {
        return channel.write(data);
    }

    @Override
    public int sendto(byte[] data, int flags, Pointer dest_addr, int addrlen) {
        if (dest_addr == null || (flags & ~(MSG_NOSIGNAL | MSG_DONTWAIT)) != 0) {
            return super.sendto(data, flags, dest_addr, addrlen);
        }

        try {
            return channel.send(data, getAddress(dest_addr, dest_addr.getShort(0)));
        } catch (IOException e) {
            return -SocketErrors.getErrno(e);
        }
    }

    @Override
    public boolean canRead() {
        return channel.canRead();
    }

    @Override
    public int getPollEvents() {
        int events = super.getPollEvents();
        return channel.hasError() ? events & ~POLLIN | POLLERR : events;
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
        if ((flags & ~(MSG_PEEK | MSG_TRUNC | MSG_NOSIGNAL)) != 0) {
            return super.recvfrom(backend, buf, len, flags, src_addr, addrlen);
        }
        return receive(buf, len, flags, src_addr, addrlen);
    }

    /**
     * Reads one datagram. What does not fit into the buffer is lost.
     */
    private int receive(Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        UdpChannel.Datagram datagram = channel.receive((flags & MSG_PEEK) != 0, (oflags & IOConstants.O_NONBLOCK) != 0, getReceiveTimeout());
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
    protected void setKeepAlive(int keepAlive) {
        // Linux takes it, and it means nothing without a connection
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

    @Override
    protected void setTcpNoDelay(int tcpNoDelay) {
        throw new AbstractMethodError();
    }

    @Override
    protected int getTcpNoDelay() {
        throw new AbstractMethodError();
    }
}
