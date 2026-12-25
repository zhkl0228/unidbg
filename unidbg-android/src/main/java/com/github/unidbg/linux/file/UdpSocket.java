package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.PortUnreachableException;
import java.net.StandardProtocolFamily;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.util.Arrays;
import java.util.concurrent.TimeUnit;

public class UdpSocket extends InetSocketIO implements FileIO {

    private static final Logger log = LoggerFactory.getLogger(UdpSocket.class);

    private static final int MAX_DATAGRAM_SIZE = 0x10000;
    private static final int LONG_WAIT_MILLIS = 3000;

    private static class Datagram {
        final byte[] data;
        final InetSocketAddress source;

        Datagram(byte[] data, InetSocketAddress source) {
            this.data = data;
            this.source = source;
        }
    }

    private final DatagramChannel channel;

    public UdpSocket(Emulator<?> emulator) {
        this(emulator, AF_INET);
    }

    /**
     * @throws UnsupportedOperationException for AF_INET6 when the host has no IPv6
     */
    public UdpSocket(Emulator<?> emulator, short family) {
        super(family);
        try {
            this.channel = DatagramChannel.open(family == AF_INET ? StandardProtocolFamily.INET : StandardProtocolFamily.INET6);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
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
        com.alibaba.fastjson.util.IOUtils.close(channel);
    }

    @Override
    protected int bind(InetSocketAddress address) throws IOException {
        if (channel.getLocalAddress() != null) {
            return -UnixEmulator.EINVAL;
        }
        channel.bind(address);
        return 0;
    }

    /**
     * Unlike with TCP a socket may connect again, to another peer.
     */
    @Override
    protected int connect(InetSocketAddress address) throws IOException {
        channel.disconnect();
        channel.connect(address);
        return 0;
    }

    @Override
    protected InetSocketAddress getLocalSocketAddress() throws IOException {
        InetSocketAddress address = (InetSocketAddress) channel.getLocalAddress();
        return address == null ? new InetSocketAddress(0) : address; // not bound
    }

    @Override
    protected InetSocketAddress getRemoteSocketAddress() throws IOException {
        return (InetSocketAddress) channel.getRemoteAddress();
    }

    @Override
    public int write(byte[] data) {
        if (!channel.isConnected()) {
            return -UnixEmulator.EDESTADDRREQ;
        }
        try {
            channel.write(ByteBuffer.wrap(data));
            return data.length;
        } catch (IOException e) {
            return -getErrno(e);
        }
    }

    @Override
    public int sendto(byte[] data, int flags, Pointer dest_addr, int addrlen) {
        if (dest_addr == null || (flags & ~(MSG_NOSIGNAL | MSG_DONTWAIT)) != 0) {
            return super.sendto(data, flags, dest_addr, addrlen);
        }

        try {
            InetSocketAddress address = getAddress(dest_addr, dest_addr.getShort(0));
            if (log.isDebugEnabled()) {
                Inspector.inspect(data, "sendto address=" + address);
            }
            channel.send(ByteBuffer.wrap(data), address);
            return data.length;
        } catch (IOException e) {
            return -getErrno(e);
        }
    }

    private Datagram received; // the next one to read
    private boolean refused; // the peer of a connected socket has nobody at the port
    private long totalReceived;
    private ByteBuffer receiveBuffer;

    @Override
    public boolean canRead() {
        if (received != null || refused) {
            return true;
        }
        if (receiveBuffer == null) {
            receiveBuffer = ByteBuffer.allocate(MAX_DATAGRAM_SIZE);
        }
        receiveBuffer.clear();
        try {
            channel.configureBlocking(false);
            InetSocketAddress source = (InetSocketAddress) channel.receive(receiveBuffer);
            channel.configureBlocking(true); // for sending
            if (source == null) {
                return false;
            }
            received = new Datagram(Arrays.copyOf(receiveBuffer.array(), receiveBuffer.position()), source);
            totalReceived++;
            if (log.isDebugEnabled()) {
                Inspector.inspect(received.data, "received from " + source);
            }
            return true;
        } catch (PortUnreachableException e) {
            log.debug("canRead", e);
            refused = true;
            return true;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public int getPollEvents() {
        int events = super.getPollEvents();
        return refused ? events & ~POLLIN | POLLERR : events;
    }

    @Override
    protected int takeError() {
        canRead();
        boolean refused = this.refused;
        this.refused = false;
        return refused ? UnixEmulator.ECONNREFUSED : 0;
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
        canRead();
        return received == null ? 0 : received.data.length;
    }

    /**
     * The number of datagrams, as one may be empty.
     */
    @Override
    public long getTotalInput() {
        canRead();
        return totalReceived;
    }

    /**
     * Waits in Java, when the caller has not already waited. A datagram may never come, so this keeps to the limits
     * that the guest gave.
     */
    private boolean waitForDatagram() {
        boolean dontWait = (oflags & IOConstants.O_NONBLOCK) != 0;
        long startNanos = System.nanoTime();
        boolean warned = false;
        while (!canRead()) {
            long waited = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);
            if (dontWait || getReceiveTimeout() > 0 && waited >= getReceiveTimeout()) {
                return false;
            }
            if (!warned && getReceiveTimeout() == 0 && waited >= LONG_WAIT_MILLIS) {
                warned = true;
                log.warn("{} waits for a datagram without a limit, and no other thread of the guest runs meanwhile", this);
            }
            try {
                TimeUnit.MILLISECONDS.sleep(1);
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        }
        return true;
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
        if (!waitForDatagram()) {
            return -UnixEmulator.EAGAIN;
        }
        if (refused) {
            refused = false;
            return -UnixEmulator.ECONNREFUSED;
        }
        Datagram datagram = received;
        if ((flags & MSG_PEEK) == 0) {
            received = null;
        }
        int size = Math.min(len, datagram.data.length);
        if (size > 0) {
            buf.write(0, datagram.data, 0, size);
        }
        if (src_addr != null) {
            fillAddress(datagram.source, src_addr, addrlen);
        }
        return (flags & MSG_TRUNC) != 0 ? datagram.data.length : size;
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
