package com.github.unidbg.unix.file;

import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.apache.commons.io.IOUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.PortUnreachableException;
import java.net.SocketOption;
import java.net.StandardProtocolFamily;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.channels.MembershipKey;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

/**
 * What is behind a UDP socket of the guest. Errors are the negative numbers of {@link UnixEmulator}.
 */
public final class UdpChannel {

    private static final Logger log = LoggerFactory.getLogger(UdpChannel.class);

    private static final int MAX_DATAGRAM_SIZE = 0x10000;
    private static final int LONG_WAIT_MILLIS = 3000;

    /**
     * What a read gets.
     */
    public static final class Datagram {
        private final byte[] data;
        private final InetSocketAddress source;
        private final int error;

        private Datagram(byte[] data, InetSocketAddress source) {
            this.data = data;
            this.source = source;
            this.error = 0;
        }

        private Datagram(int error) {
            this.data = null;
            this.source = null;
            this.error = error;
        }

        /**
         * @return the negative errno of the read, 0 with a datagram
         */
        public int getError() {
            return error;
        }

        public InetSocketAddress getSource() {
            return source;
        }

        public int length() {
            return Objects.requireNonNull(data).length;
        }

        /**
         * What does not fit is lost.
         *
         * @return how much did
         */
        public int copyTo(Pointer buffer, int count) {
            int size = Math.min(count, length());
            if (size > 0) {
                buffer.write(0, data, 0, size);
            }
            return size;
        }
    }

    private static final int DISCARD_PORT = 9;

    /**
     * @return the address of the host that a datagram to the destination would come from, null when there is no way to it
     */
    public static InetAddress getSource(InetAddress destination) {
        try (DatagramChannel channel = DatagramChannel.open(destination instanceof Inet6Address ? StandardProtocolFamily.INET6 : StandardProtocolFamily.INET)) {
            channel.connect(new InetSocketAddress(destination, DISCARD_PORT)); // which sends nothing
            return ((InetSocketAddress) channel.getLocalAddress()).getAddress();
        } catch (IOException | UnsupportedOperationException e) { // the latter when the host has no IPv6
            log.debug("getSource destination={}", destination, e);
            return null;
        }
    }

    private final StandardProtocolFamily family;
    private final DatagramChannel channel;

    /**
     * @throws UnsupportedOperationException for IPv6 when the host has none
     */
    public UdpChannel(boolean ipv6) {
        this.family = ipv6 ? StandardProtocolFamily.INET6 : StandardProtocolFamily.INET;
        try {
            this.channel = DatagramChannel.open(family);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public void close() {
        IOUtils.closeQuietly(channel);
    }

    public int bind(InetSocketAddress address) throws IOException {
        if (channel.getLocalAddress() != null) {
            return -UnixEmulator.EINVAL;
        }
        channel.bind(address.getPort() == 0 ? new InetSocketAddress(address.getAddress(), findPort(address.getAddress())) : address);
        return 0;
    }

    /**
     * Before Java 14 a socket that disconnects, as it does to send elsewhere, only keeps a port that it was bound to by its
     * number, and gets another one in place of a port that the system has chosen.
     *
     * @param address null for all of them
     */
    private int findPort(InetAddress address) throws IOException {
        try (DatagramChannel free = DatagramChannel.open(family)) {
            free.bind(new InetSocketAddress(address, 0));
            return ((InetSocketAddress) free.getLocalAddress()).getPort();
        }
    }

    private void bindToAnyPort() throws IOException {
        if (channel.getLocalAddress() == null) {
            channel.bind(new InetSocketAddress(findPort(null)));
        }
    }

    /**
     * Unlike with TCP a socket may connect again, to another peer.
     */
    public int connect(InetSocketAddress address) throws IOException {
        bindToAnyPort();
        receiveAll(null);
        channel.disconnect();
        channel.connect(address);
        return 0;
    }

    public void disconnect() throws IOException {
        channel.disconnect();
    }

    public InetSocketAddress getLocalAddress() throws IOException {
        InetSocketAddress address = (InetSocketAddress) channel.getLocalAddress();
        return address == null ? new InetSocketAddress(0) : address; // not bound
    }

    /**
     * @return null when the socket is not connected.
     */
    public InetSocketAddress getRemoteAddress() throws IOException {
        return (InetSocketAddress) channel.getRemoteAddress();
    }

    public boolean isConnected() {
        return channel.isConnected();
    }

    /**
     * Sends to the peer of a connected socket.
     */
    public int write(byte[] data) {
        if (refused) {
            return -takeError();
        }
        if (!channel.isConnected()) {
            return -UnixEmulator.EDESTADDRREQ;
        }
        try {
            channel.write(ByteBuffer.wrap(data));
            return data.length;
        } catch (IOException e) {
            return -SocketErrors.getErrno(e);
        }
    }

    public int send(byte[] data, InetSocketAddress address) {
        if (log.isDebugEnabled()) {
            Inspector.inspect(data, "sendto address=" + address);
        }
        if (refused) {
            return -takeError();
        }
        try {
            bindToAnyPort();
            InetSocketAddress peer = getRemoteAddress();
            if (peer == null || peer.equals(address)) {
                channel.send(ByteBuffer.wrap(data), address);
            } else {
                sendElsewhere(data, address, peer);
            }
            return data.length;
        } catch (IOException e) {
            return -SocketErrors.getErrno(e);
        }
    }

    /**
     * A connected socket of Java only sends to its peer, so this one has none meanwhile.
     */
    private void sendElsewhere(byte[] data, InetSocketAddress address, InetSocketAddress peer) throws IOException {
        receiveAll(null);
        channel.disconnect();
        try {
            channel.send(ByteBuffer.wrap(data), address);
        } finally {
            receiveAll(peer);
            channel.connect(peer);
        }
    }

    private final Deque<Datagram> received = new ArrayDeque<>(); // what the guest has not read yet
    private boolean refused; // the peer of a connected socket has nobody at the port
    private long totalReceived;
    private ByteBuffer receiveBuffer;

    public boolean canRead() {
        return !received.isEmpty() || refused || receiveNext(null);
    }

    /**
     * Takes all that has come, as Java throws it away when it connects.
     *
     * @param source where it has to be from, null for anywhere
     */
    private void receiveAll(InetSocketAddress source) {
        while (!refused) {
            if (!receiveNext(source)) {
                return;
            }
        }
    }

    /**
     * @param from only what is from there is kept, null for all
     * @return whether there was a datagram or an error
     */
    private boolean receiveNext(InetSocketAddress from) {
        if (!channel.isOpen()) {
            return false; // nothing comes any more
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
            if (from != null && !from.equals(source)) {
                return true;
            }
            Datagram datagram = new Datagram(Arrays.copyOf(receiveBuffer.array(), receiveBuffer.position()), source);
            received.add(datagram);
            totalReceived++;
            if (log.isDebugEnabled()) {
                Inspector.inspect(datagram.data, "received from " + source);
            }
            return true;
        } catch (PortUnreachableException e) {
            log.debug("receiveNext", e);
            refused = true;
            return true;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    public boolean hasError() {
        return getError() != 0;
    }

    public int takeError() {
        int error = getError();
        this.refused = false;
        return error;
    }

    /**
     * @return what {@link #takeError()} would give
     */
    public int getError() {
        canRead();
        return refused ? UnixEmulator.ECONNREFUSED : 0;
    }

    /**
     * @return the size of the next datagram, -1 without any.
     */
    public int available() {
        canRead();
        return received.isEmpty() ? -1 : received.element().length();
    }

    /**
     * The number of datagrams, as one may be empty.
     */
    public long getTotalInput() {
        canRead();
        return totalReceived;
    }

    /**
     * Waits in Java, when the caller has not already waited. A datagram may never come, so this keeps to the limits
     * that the guest gave.
     *
     * @param timeoutMillis 0 for no limit
     * @return whether none came
     */
    private boolean waitTimesOut(boolean dontWait, long timeoutMillis) {
        long startNanos = System.nanoTime();
        boolean warned = false;
        while (!canRead()) {
            long waited = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);
            if (dontWait || timeoutMillis > 0 && waited >= timeoutMillis) {
                return true;
            }
            if (!warned && timeoutMillis == 0 && waited >= LONG_WAIT_MILLIS) {
                warned = true;
                log.warn("{} waits for a datagram without a limit, and no other thread of the guest runs meanwhile", this);
            }
            try {
                TimeUnit.MILLISECONDS.sleep(1);
            } catch (InterruptedException e) {
                throw new IllegalStateException(e);
            }
        }
        return false;
    }

    /**
     * @param peek leaves the datagram to be read again
     * @param dontWait false to wait in Java, unless there is something
     * @param timeoutMillis how long it waits then, 0 for no limit
     */
    public Datagram receive(boolean peek, boolean dontWait, long timeoutMillis) {
        if (waitTimesOut(dontWait, timeoutMillis)) {
            return new Datagram(-UnixEmulator.EAGAIN);
        }
        if (refused) {
            return new Datagram(-takeError());
        }
        return peek ? received.element() : received.remove();
    }

    /**
     * @param group what is sent there is received too, as long as the key is valid
     */
    MembershipKey join(InetAddress group, NetworkInterface networkInterface) throws IOException {
        return channel.join(group, networkInterface);
    }

    public <T> void setOption(SocketOption<T> option, T value) throws IOException {
        channel.setOption(option, value);
    }

    @Override
    public String toString() {
        return channel.toString();
    }
}
