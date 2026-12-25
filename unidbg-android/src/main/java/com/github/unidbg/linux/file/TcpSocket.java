package com.github.unidbg.linux.file;

import com.alibaba.fastjson.util.IOUtils;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.SocketOption;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.nio.channels.SelectableChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

/**
 * A TCP socket. The channel of the host never waits: this keeps the state that the kernel has for the guest, and takes in
 * what has come, as Java only tells by trying whether there is something.
 */
public class TcpSocket extends InetSocketIO implements LimitedFileIO {

    private static final Logger log = LoggerFactory.getLogger(TcpSocket.class);

    private static final int BUFFER_SIZE = 0x10000;
    private static final int MAX_AVAILABLE = 0x40000;

    private enum State {
        /** Without a connection: there never was one, connecting failed, or it was reset or closed on both sides. */
        CLOSED,
        CONNECTING,
        CONNECTED,
        LISTENING
    }

    private enum Connect {
        NOT_CALLED,
        /** The guest was not told yet how it ended. */
        CALLED,
        DONE
    }

    private final Emulator<?> emulator;
    private final short family;

    private State state;
    private Connect connect;

    /**
     * The channel of a connection, closed while the socket listens.
     */
    private SocketChannel channel;
    private ServerSocketChannel server; // null when it does not
    private InetSocketAddress boundAddress;

    /**
     * What the guest set, for another channel: one that failed to connect is of no use any more.
     */
    private final Map<SocketOption<?>, Object> options = new LinkedHashMap<>();

    public TcpSocket(Emulator<?> emulator) {
        this(emulator, AF_INET);
    }

    public TcpSocket(Emulator<?> emulator, short family) {
        super(family);
        this.emulator = emulator;
        this.family = family;
        this.state = State.CLOSED;
        this.connect = Connect.NOT_CALLED;
        try {
            this.channel = open();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        printOpened();
    }

    /**
     * @param listener which accepted the connection, that has the same options then
     */
    private TcpSocket(TcpSocket listener, SocketChannel channel) throws IOException {
        super(listener.family);
        this.emulator = listener.emulator;
        this.family = listener.family;
        this.state = State.CONNECTED;
        this.connect = Connect.DONE;
        this.options.putAll(listener.options);
        this.channel = channel;
        configure(channel);
        printOpened();
    }

    private void printOpened() {
        if (emulator.getSyscallHandler().isVerbose()) {
            System.out.printf("Tcp opened '%s' from %s%n", this, emulator.getContext().getLRPointer());
        }
    }

    private SocketChannel open() throws IOException {
        SocketChannel channel = SocketChannel.open();
        configure(channel);
        if (boundAddress != null) {
            channel.bind(boundAddress);
        }
        return channel;
    }

    private void configure(SocketChannel channel) throws IOException {
        channel.configureBlocking(false);
        for (Map.Entry<SocketOption<?>, Object> entry : options.entrySet()) {
            setOption(channel, entry.getKey(), entry.getValue());
        }
    }

    @SuppressWarnings("unchecked")
    private static <T> void setOption(SocketChannel channel, SocketOption<T> option, Object value) throws IOException {
        channel.setOption(option, (T) value);
    }

    private void reopen() throws IOException {
        closeChannel();
        channel = open();
    }

    private void closeChannel() {
        IOUtils.close(selector); // first: it keeps a channel open that is registered
        selector = null;
        IOUtils.close(channel);
        IOUtils.close(server);
        IOUtils.close(accepted);
        server = null;
        accepted = null;
    }

    @Override
    public void close() {
        if (state == State.CONNECTED && !inputEnded) {
            takeInput(1); // no more: that makes space for the peer, whose write may then succeed before the reset comes
        }
        try {
            if (input.available() > 0) {
                channel.setOption(StandardSocketOptions.SO_LINGER, 0); // the peer gets a reset when not all was read
            }
        } catch (IOException e) {
            log.debug("close", e);
        }
        closeChannel();
        if (state != State.CLOSED) { // a thread that still waits goes on
            error = UnixEmulator.ECONNRESET;
            onDisconnected();
        }
    }

    private Selector selector;

    /**
     * @param timeoutMillis 0 not to wait, negative to wait without a limit
     * @return whether the channel is ready for the operation of {@link SelectionKey}
     */
    private boolean select(int operation, long timeoutMillis) throws IOException {
        if (selector == null) {
            selector = Selector.open();
        }
        SelectableChannel channel = server == null ? this.channel : server;
        SelectionKey key = channel.keyFor(selector);
        if (key == null) {
            channel.register(selector, operation);
        } else {
            key.interestOps(operation);
        }
        int count = timeoutMillis == 0 ? selector.selectNow() : selector.select(Math.max(timeoutMillis, 0));
        selector.selectedKeys().clear();
        return count > 0;
    }

    /**
     * Waits in Java, for a call that has not waited with the thread dispatcher.
     *
     * @param timeoutMillis 0 to wait without a limit
     * @return false when the time is up
     */
    private boolean waitFor(int operation, long startNanos, long timeoutMillis) throws IOException {
        long left = timeoutMillis - TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);
        if (timeoutMillis > 0 && left <= 0) {
            return false;
        }
        select(operation, timeoutMillis > 0 ? left : -1);
        return true;
    }

    private boolean isNonBlock() {
        return (oflags & IOConstants.O_NONBLOCK) != 0;
    }

    private final DataQueue input = new DataQueue();
    private boolean inputEnded; // the peer has sent its last
    private boolean readShutdown;
    private boolean writeShutdown;
    private int error; // an errno, which the next call that asks gives once
    private ByteBuffer receiveBuffer;

    /**
     * Looks at what has happened to the connection since the last call.
     */
    private void update() {
        if (state == State.CONNECTING) {
            try {
                if (channel.finishConnect()) {
                    onConnected();
                }
            } catch (IOException e) {
                onConnectFailed(e);
            }
        }
        if (state == State.CONNECTED && !inputEnded) {
            takeInput(MAX_AVAILABLE);
        }
    }

    private void onConnected() {
        state = State.CONNECTED;
        totalSpace++;
    }

    private void onConnectFailed(IOException e) {
        error = getErrno(e);
        onDisconnected();
        try {
            reopen();
        } catch (IOException ex) {
            throw new IllegalStateException(ex);
        }
    }

    private void onDisconnected() {
        state = State.CLOSED;
        readShutdown = true;
        writeShutdown = true;
        full = false;
    }

    /**
     * @param size how much to have, unless less has come
     */
    private void takeInput(int size) {
        if (receiveBuffer == null) {
            receiveBuffer = ByteBuffer.allocate(BUFFER_SIZE);
        }
        try {
            int count;
            do {
                if (input.available() >= size) {
                    return;
                }
                receiveBuffer.clear();
                receiveBuffer.limit(Math.min(receiveBuffer.capacity(), size));
                count = channel.read(receiveBuffer);
                if (count > 0) {
                    input.add(receiveBuffer.array(), 0, count);
                }
            } while (count > 0);
            if (count == -1) {
                inputEnded = true;
                readShutdown = true;
                checkBothEnded();
            }
        } catch (IOException e) {
            error = getErrno(e);
            onDisconnected();
        }
    }

    private void checkBothEnded() {
        if (inputEnded && writeShutdown) {
            onDisconnected();
        }
    }

    @Override
    protected int takeError() {
        update();
        int error = this.error;
        this.error = 0;
        return error;
    }

    /**
     * Never waits: gives EINPROGRESS for a connection that is started, and EALREADY for one that still is. When it no longer
     * is connecting the next call tells how it ended.
     */
    @Override
    protected int connect(InetSocketAddress address) throws IOException {
        update();
        if (connect == Connect.DONE || state == State.LISTENING) {
            return -UnixEmulator.EISCONN;
        }
        if (connect == Connect.NOT_CALLED) {
            startConnect(address);
            connect = Connect.CALLED;
            return -UnixEmulator.EINPROGRESS;
        }
        if (state == State.CONNECTING) {
            return -UnixEmulator.EALREADY;
        }
        if (state == State.CONNECTED) {
            connect = Connect.DONE;
            return 0;
        }
        connect = Connect.NOT_CALLED;
        readShutdown = false;
        writeShutdown = false;
        return error == 0 ? -UnixEmulator.ECONNABORTED : -takeError();
    }

    private void startConnect(InetSocketAddress address) throws IOException {
        try {
            state = State.CONNECTING;
            if (channel.connect(address)) {
                onConnected();
            }
        } catch (ConnectException e) { // some hosts tell at once
            onConnectFailed(e);
        } catch (IOException e) {
            state = State.CLOSED;
            reopen();
            throw e;
        }
    }

    public boolean isConnecting() {
        update();
        return state == State.CONNECTING;
    }

    /**
     * Waits in Java until the connection is there or has failed, at most for the time of SO_SNDTIMEO.
     *
     * @return false when the time is up
     */
    public boolean waitForConnection() {
        try {
            long startNanos = System.nanoTime();
            while (isConnecting()) {
                if (!waitFor(SelectionKey.OP_CONNECT, startNanos, getSendTimeout())) {
                    return false;
                }
            }
            return true;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private boolean full; // the last write found no space for all of it
    private long totalSpace;

    private boolean hasSpace() {
        try {
            if (full && select(SelectionKey.OP_WRITE, 0)) {
                full = false;
                totalSpace++;
            }
            return !full;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public long getTotalSpace() {
        return totalSpace;
    }

    @Override
    public boolean canWrite() {
        update();
        return state != State.CONNECTING && (error != 0 || state != State.CONNECTED || writeShutdown || hasSpace());
    }

    @Override
    public int write(byte[] data) {
        return write(data, false);
    }

    @Override
    public int write(byte[] data, boolean dontWait) {
        if (log.isDebugEnabled()) {
            Inspector.inspect(data, "write " + this);
        }
        update();
        if (state == State.CONNECTING && (dontWait || !waitForConnection())) {
            return -UnixEmulator.EAGAIN;
        }
        if (error != 0) {
            return -takeError();
        }
        if (state != State.CONNECTED || writeShutdown) {
            return -UnixEmulator.EPIPE;
        }
        ByteBuffer buffer = ByteBuffer.wrap(data);
        try {
            long startNanos = System.nanoTime();
            while (true) {
                int written;
                do {
                    written = channel.write(buffer);
                } while (written > 0 && buffer.hasRemaining());
                if (!buffer.hasRemaining()) {
                    return data.length;
                }
                full = true;
                if (dontWait || !waitFor(SelectionKey.OP_WRITE, startNanos, getSendTimeout())) {
                    return buffer.position() == 0 ? -UnixEmulator.EAGAIN : buffer.position();
                }
            }
        } catch (IOException e) {
            onDisconnected();
            int errno = inputEnded ? UnixEmulator.EPIPE : getErrno(e); // a reset after the end is no ECONNRESET
            if (buffer.position() == 0) {
                return -errno;
            }
            error = errno;
            return buffer.position();
        }
    }

    @Override
    public boolean raisesSignal(int count) {
        return count == 0;
    }

    @Override
    public int sendto(byte[] data, int flags, Pointer dest_addr, int addrlen) {
        if ((flags & ~(MSG_NOSIGNAL | MSG_DONTWAIT | MSG_EOR)) != 0) {
            return super.sendto(data, flags, dest_addr, addrlen);
        }
        return write(data, (flags & MSG_DONTWAIT) != 0); // the address means nothing for a connection
    }

    /**
     * Whether a read has something to give at once: data, the end of the stream or an error.
     */
    @Override
    public boolean canRead() {
        update();
        return input.available() > 0 || error != 0 || readShutdown || state == State.CLOSED || state == State.LISTENING;
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        return receive(buffer, count, 0);
    }

    @Override
    public int recvfrom(Backend backend, Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        if ((flags & ~(MSG_PEEK | MSG_NOSIGNAL)) != 0) {
            return super.recvfrom(backend, buf, len, flags, src_addr, addrlen);
        }
        if (addrlen != null) {
            addrlen.setInt(0, 0); // a connection does not tell where the data is from
        }
        return receive(buf, len, flags);
    }

    private int receive(Pointer buffer, int count, int flags) {
        if (state == State.LISTENING) {
            return -UnixEmulator.ENOTCONN;
        }
        try {
            long startNanos = System.nanoTime();
            while (!canRead()) {
                int operation = state == State.CONNECTING ? SelectionKey.OP_CONNECT : SelectionKey.OP_READ;
                if (isNonBlock() || !waitFor(operation, startNanos, getReceiveTimeout())) {
                    return -UnixEmulator.EAGAIN;
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        if (input.available() == 0) {
            if (inputEnded) {
                return 0;
            }
            return error != 0 ? -takeError() : readShutdown ? 0 : -UnixEmulator.ENOTCONN;
        }
        byte[] data = input.read(count, (flags & MSG_PEEK) != 0);
        buffer.write(0, data, 0, data.length);
        if (log.isDebugEnabled()) {
            Inspector.inspect(data, "read " + this);
        }
        return data.length;
    }

    @Override
    protected int available() {
        update();
        return state == State.LISTENING ? -UnixEmulator.EINVAL : input.available();
    }

    @Override
    public int getPollEvents() {
        if (state == State.LISTENING) {
            return hasConnection() ? POLLIN : 0;
        }
        update();
        if (state == State.CONNECTING) {
            return 0;
        }
        int events = writeShutdown || hasSpace() ? POLLOUT : 0;
        if (input.available() > 0) {
            events |= POLLIN;
        }
        if (readShutdown) {
            events |= POLLIN | POLLRDHUP;
        }
        if (state == State.CLOSED || readShutdown && writeShutdown) {
            events |= POLLHUP;
        }
        return error == 0 ? events : events | POLLERR;
    }

    @Override
    public long getTotalInput() {
        if (state == State.LISTENING) {
            return totalAccepted;
        }
        return input.getTotalWritten() + (readShutdown ? 1 : 0);
    }

    private SocketChannel accepted; // the next connection for the guest
    private long totalAccepted;

    private boolean hasConnection() {
        try {
            if (accepted == null) {
                accepted = server.accept();
                if (accepted != null) {
                    totalAccepted++;
                }
            }
            return accepted != null;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Whether an accept has something to give at once: a connection or an error.
     */
    public boolean canAccept() {
        return state != State.LISTENING || hasConnection();
    }

    @Override
    public int listen(int backlog) {
        if (state == State.LISTENING) {
            return 0;
        }
        if (state != State.CLOSED || connect != Connect.NOT_CALLED) {
            return -UnixEmulator.EINVAL;
        }
        try {
            closeChannel();
            server = ServerSocketChannel.open();
            server.configureBlocking(false);
            for (Map.Entry<SocketOption<?>, Object> entry : options.entrySet()) {
                setServerOption(entry.getKey(), entry.getValue());
            }
            server.bind(boundAddress, backlog == 0 ? 1 : backlog); // Java takes 0 for the default
            boundAddress = (InetSocketAddress) server.getLocalAddress();
            state = State.LISTENING;
            return 0;
        } catch (IOException e) {
            int errno = getErrno(e);
            try {
                reopen();
            } catch (IOException ex) {
                throw new IllegalStateException(ex);
            }
            return -errno;
        }
    }

    @SuppressWarnings("unchecked")
    private <T> void setServerOption(SocketOption<T> option, Object value) throws IOException {
        if (server.supportedOptions().contains(option)) { // the others are for the connections
            server.setOption(option, (T) value);
        }
    }

    @Override
    public AndroidFileIO accept(Pointer addr, Pointer addrlen) {
        if (state != State.LISTENING) { // also when another thread ended that while this one waited
            emulator.getMemory().setErrno(UnixEmulator.EINVAL);
            return null;
        }
        try {
            long startNanos = System.nanoTime();
            while (!canAccept()) {
                if (isNonBlock() || !waitFor(SelectionKey.OP_ACCEPT, startNanos, getReceiveTimeout())) {
                    emulator.getMemory().setErrno(UnixEmulator.EAGAIN);
                    return null;
                }
            }
            TcpSocket io = new TcpSocket(this, accepted);
            accepted = null;
            if (addr != null) {
                io.getpeername(addr, addrlen);
            }
            return io;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    protected int bind(InetSocketAddress address) throws IOException {
        if (server != null || channel.getLocalAddress() != null) {
            return -UnixEmulator.EINVAL;
        }
        channel.bind(address);
        boundAddress = (InetSocketAddress) channel.getLocalAddress();
        return 0;
    }

    @Override
    protected InetSocketAddress getRemoteSocketAddress() throws IOException {
        update();
        return state == State.CONNECTED ? (InetSocketAddress) channel.getRemoteAddress() : null;
    }

    @Override
    protected InetSocketAddress getLocalSocketAddress() throws IOException {
        InetSocketAddress address = (InetSocketAddress) (server == null ? channel.getLocalAddress() : server.getLocalAddress());
        return address == null ? new InetSocketAddress(0) : address; // not bound
    }

    @Override
    public int shutdown(int how) {
        if (how < SHUT_RD || how > SHUT_RDWR) {
            return -UnixEmulator.EINVAL;
        }
        update();
        try {
            if (state == State.LISTENING) {
                if (how != SHUT_WR) {
                    state = State.CLOSED;
                    boundAddress = null; // connections may still use the port
                    reopen();
                }
                return 0;
            }
            if (state == State.CONNECTING) {
                state = State.CLOSED;
                connect = Connect.NOT_CALLED;
                error = UnixEmulator.ECONNRESET;
                reopen();
                return 0;
            }
            readShutdown |= how != SHUT_WR;
            if (state == State.CLOSED) {
                writeShutdown |= how != SHUT_RD;
                return -UnixEmulator.ENOTCONN;
            }
            if (how != SHUT_RD && !writeShutdown) {
                writeShutdown = true;
                channel.shutdownOutput();
                checkBothEnded();
            }
            return 0;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private <T> void setOption(SocketOption<T> option, T value) throws IOException {
        options.put(option, value);
        if (server == null) {
            channel.setOption(option, value);
        } else {
            setServerOption(option, value);
        }
    }

    @Override
    protected void setKeepAlive(int keepAlive) throws IOException {
        setOption(StandardSocketOptions.SO_KEEPALIVE, keepAlive != 0);
    }

    @Override
    protected void setSendBufferSize(int size) throws IOException {
        setOption(StandardSocketOptions.SO_SNDBUF, size);
    }

    @Override
    protected void setReceiveBufferSize(int size) throws IOException {
        setOption(StandardSocketOptions.SO_RCVBUF, size);
    }

    @Override
    protected void setReuseAddress(int reuseAddress) throws IOException {
        setOption(StandardSocketOptions.SO_REUSEADDR, reuseAddress != 0);
    }

    @Override
    protected void setLinger(int seconds) throws IOException {
        setOption(StandardSocketOptions.SO_LINGER, seconds);
    }

    @Override
    protected void setTcpNoDelay(int tcpNoDelay) throws IOException {
        setOption(StandardSocketOptions.TCP_NODELAY, tcpNoDelay != 0);
    }

    @Override
    protected int getTcpNoDelay() {
        return Boolean.TRUE.equals(options.get(StandardSocketOptions.TCP_NODELAY)) ? 1 : 0;
    }

    @Override
    public String toString() {
        return String.valueOf(server == null ? channel : server);
    }
}
