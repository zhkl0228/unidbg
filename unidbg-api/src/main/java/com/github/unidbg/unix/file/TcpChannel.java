package com.github.unidbg.unix.file;

import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.apache.commons.io.IOUtils;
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
import java.util.function.IntSupplier;

/**
 * What is behind a TCP socket of the guest: a channel of Java that does not block, and the state that the guest sees. Errors
 * are the negative numbers of {@link UnixEmulator}. This behaves as Linux does, and Darwin overrides what differs there.
 */
public class TcpChannel {

    private static final Logger log = LoggerFactory.getLogger(TcpChannel.class);

    public static final int SHUT_RD = 0;
    public static final int SHUT_WR = 1;
    public static final int SHUT_RDWR = 2;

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

    public TcpChannel() {
        this.state = State.CLOSED;
        this.connect = Connect.NOT_CALLED;
        try {
            this.channel = open();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * @param listener which accepted the connection, that has the same options then
     */
    protected TcpChannel(TcpChannel listener, SocketChannel channel) throws IOException {
        this.state = State.CONNECTED;
        this.connect = Connect.DONE;
        this.options.putAll(listener.options);
        this.channel = channel;
        this.acceptedPort = ((InetSocketAddress) channel.getLocalAddress()).getPort();
        configure(channel);
    }

    private int acceptedPort;

    /**
     * @return the port that the connection came in on, 0 for one that the guest has made
     */
    public final int getAcceptedPort() {
        return acceptedPort;
    }

    /**
     * @return the channel for a connection that this one accepted
     */
    protected TcpChannel createAccepted(SocketChannel channel) throws IOException {
        return new TcpChannel(this, channel);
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
        IOUtils.closeQuietly(selector); // first: it keeps a channel open that is registered
        selector = null;
        IOUtils.closeQuietly(channel);
        IOUtils.closeQuietly(server);
        IOUtils.closeQuietly(accepted);
        server = null;
        accepted = null;
    }

    public final void close() {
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
     * @param operation one of {@link SelectionKey}, such as {@link SelectionKey#OP_READ}
     * @param timeoutMillis 0 not to wait, negative to wait without a limit
     * @return whether the channel is ready for the operation
     */
    @SuppressWarnings("MagicConstant") // all callers give an operation of SelectionKey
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
     * Waits in Java, for code there: a call of the guest has the other threads run meanwhile.
     *
     * @param timeoutMillis 0 to wait without a limit
     * @return whether the time is up
     */
    private boolean waitTimesOut(int operation, long startNanos, long timeoutMillis) throws IOException {
        long left = timeoutMillis - TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos);
        if (timeoutMillis > 0 && left <= 0) {
            return true;
        }
        select(operation, timeoutMillis > 0 ? left : -1);
        return false;
    }

    private final DataQueue input = new DataQueue();
    private boolean inputEnded; // the peer has sent its last
    private boolean readShutdown;
    private boolean writeShutdown;
    private int error; // an errno, which the next call that asks gives once
    private ByteBuffer receiveBuffer;

    private boolean looked;

    /**
     * Has several questions answered from one look at the connection. Otherwise the answers may not fit together, as the peer can
     * end it between two of them.
     */
    public final int inOneLook(IntSupplier questions) {
        update();
        looked = true;
        try {
            return questions.getAsInt();
        } finally {
            looked = false;
        }
    }

    /**
     * Looks at what has happened to the connection since the last call.
     */
    private void update() {
        if (looked) {
            return;
        }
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
        error = SocketErrors.getErrno(e);
        onDisconnected();
        try {
            reopen();
        } catch (IOException ex) {
            throw new IllegalStateException(ex);
        }
    }

    /**
     * There is no connection any more, and there will be no other.
     */
    protected final void onDisconnected() {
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
            error = SocketErrors.getErrno(e);
            onDisconnected();
        }
    }

    private void checkBothEnded() {
        if (inputEnded && writeShutdown) {
            onDisconnected();
        }
    }

    public final int takeError() {
        int error = getError();
        this.error = 0;
        return error;
    }

    /**
     * @return what {@link #takeError()} would give
     */
    public final int getError() {
        update();
        return error;
    }

    public final boolean hasError() {
        return getError() != 0;
    }

    /**
     * Never waits: gives EINPROGRESS for a connection that is started, and EALREADY for one that still is.
     */
    public final int connect(InetSocketAddress address) throws IOException {
        update();
        if (state == State.LISTENING) {
            return connectListening();
        }
        if (connect == Connect.DONE) {
            return -UnixEmulator.EISCONN;
        }
        if (connect == Connect.NOT_CALLED) {
            startConnect(address);
            connect = Connect.CALLED;
            return -UnixEmulator.EINPROGRESS;
        }
        return state == State.CONNECTING ? -UnixEmulator.EALREADY : connectAgain();
    }

    protected int connectListening() {
        return -UnixEmulator.EISCONN;
    }

    /**
     * The first connect after one that did not wait has ended: it tells how.
     */
    protected int connectAgain() {
        return getConnectResult();
    }

    /**
     * @return 0 when the connection that was started is there, or the negative errno of why it is not
     */
    public final int getConnectResult() {
        if (state == State.CONNECTED) {
            connect = Connect.DONE;
            return 0;
        }
        int errno = error == 0 ? UnixEmulator.ECONNABORTED : takeError();
        onConnectFailureTold();
        return -errno;
    }

    /**
     * The guest knows that connecting failed.
     */
    protected void onConnectFailureTold() {
        connect = Connect.NOT_CALLED; // it may try again
        readShutdown = false;
        writeShutdown = false;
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

    public final boolean isConnecting() {
        update();
        return state == State.CONNECTING;
    }

    public final boolean isConnected() {
        update();
        return state == State.CONNECTED;
    }

    public final boolean isListening() {
        return state == State.LISTENING;
    }

    /**
     * @return whether there was a connection, or an attempt to make one, that is over
     */
    public final boolean isDisconnected() {
        update();
        return state == State.CLOSED && readShutdown && writeShutdown;
    }

    /**
     * @param timeoutMillis 0 to wait without a limit
     * @return false when the time is up
     */
    private boolean waitForConnection(long timeoutMillis) {
        try {
            long startNanos = System.nanoTime();
            while (isConnecting()) {
                if (waitTimesOut(SelectionKey.OP_CONNECT, startNanos, timeoutMillis)) {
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

    public final boolean hasSpace() {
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

    /**
     * @return how often there was space again so far
     */
    public final long getTotalSpace() {
        return totalSpace;
    }

    public final boolean canWrite() {
        update();
        return state != State.CONNECTING && (error != 0 || state != State.CONNECTED || writeShutdown || hasSpace());
    }

    /**
     * @return whether a write that comes before the connection waits for it, or fails
     */
    protected boolean isWriteWaitingForConnection() {
        return true;
    }

    /**
     * @return the negative errno of a write that cannot be, 0 when it can
     */
    protected int checkWrite() {
        if (error != 0) {
            return -takeError();
        }
        return state != State.CONNECTED || writeShutdown ? -UnixEmulator.EPIPE : 0;
    }

    /**
     * @param dontWait true to write only what there is space for
     * @param timeoutMillis how long to wait in Java else, 0 for no limit
     */
    public final int write(byte[] data, boolean dontWait, long timeoutMillis) {
        if (log.isDebugEnabled()) {
            Inspector.inspect(data, "write " + this);
        }
        update();
        if (state == State.CONNECTING && isWriteWaitingForConnection() && (dontWait || !waitForConnection(timeoutMillis))) {
            return -UnixEmulator.EAGAIN;
        }
        int failure = checkWrite();
        if (failure != 0) {
            return failure;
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
                if (dontWait || waitTimesOut(SelectionKey.OP_WRITE, startNanos, timeoutMillis)) {
                    return buffer.position() == 0 ? -UnixEmulator.EAGAIN : buffer.position();
                }
            }
        } catch (IOException e) {
            onDisconnected();
            return onWriteFailed(e, buffer.position());
        }
    }

    /**
     * @param written how much was written before
     * @return what the write returns
     */
    protected int onWriteFailed(IOException e, int written) {
        int errno = inputEnded ? UnixEmulator.EPIPE : SocketErrors.getErrno(e); // a reset after the end is no ECONNRESET
        if (written == 0) {
            return -errno;
        }
        setError(errno);
        return written;
    }

    /**
     * Has the next call that asks get an error.
     */
    protected final void setError(int errno) {
        this.error = errno;
    }

    /**
     * Whether a read has something to give at once: data, the end of the stream or an error.
     */
    public final boolean canRead() {
        return canRead(1);
    }

    /**
     * Whether so many bytes are there to read, or no more will come. When that is more than this takes from the host before
     * the guest reads, as much as that is enough.
     */
    public final boolean canRead(int count) {
        update();
        return input.available() >= Math.min(count, MAX_AVAILABLE) || error != 0 || readShutdown || state == State.CLOSED || state == State.LISTENING;
    }

    /**
     * Waits in Java until {@link #canRead()}.
     *
     * @param timeoutMillis 0 for no limit
     * @return false when the time was up before
     */
    private boolean waitForInput(long timeoutMillis) {
        try {
            long startNanos = System.nanoTime();
            while (!canRead()) {
                int operation = state == State.CONNECTING ? SelectionKey.OP_CONNECT : SelectionKey.OP_READ;
                if (waitTimesOut(operation, startNanos, timeoutMillis)) {
                    return false;
                }
            }
            return true;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * @param dontWait false to wait in Java, unless something is there
     * @param timeoutMillis how long it waits then, 0 for no limit
     */
    public final int receive(Pointer buffer, int count, boolean peek, boolean dontWait, long timeoutMillis) {
        if (state == State.LISTENING) {
            return -UnixEmulator.ENOTCONN;
        }
        if (!canRead() && (dontWait || !waitForInput(timeoutMillis))) {
            return -UnixEmulator.EAGAIN;
        }
        if (input.available() == 0) {
            if (inputEnded && isEndBeforeError()) {
                return 0;
            }
            return error != 0 ? -takeError() : readShutdown ? 0 : -UnixEmulator.ENOTCONN;
        }
        byte[] data = input.read(count, peek);
        buffer.write(0, data, 0, data.length);
        if (log.isDebugEnabled()) {
            Inspector.inspect(data, "read " + this);
        }
        return data.length;
    }

    /**
     * @return whether a read at the end of the input tells that, and leaves an error that is there for another call
     */
    protected boolean isEndBeforeError() {
        return true;
    }

    /**
     * Drops what was not read, and has the reads from now on find the end.
     */
    protected final void discardInput() {
        input.clear();
        inputEnded = true;
        readShutdown = true;
        checkBothEnded();
    }

    public final int available() {
        update();
        return input.available();
    }

    /**
     * @return whether the peer has sent its last, or the guest wants no more
     */
    public final boolean isInputEnded() {
        update();
        return readShutdown;
    }

    /**
     * @return whether the peer has sent its last
     */
    public final boolean isEndedByPeer() {
        update();
        return inputEnded;
    }

    public final boolean isOutputEnded() {
        update();
        return writeShutdown;
    }

    /**
     * @return how much has come in so far, read or not, and one more for the end. For one that listens the connections
     */
    public final long getTotalInput() {
        if (state == State.LISTENING) {
            return totalAccepted;
        }
        return input.getTotalWritten() + (readShutdown ? 1 : 0);
    }

    private SocketChannel accepted; // the next connection for the guest
    private long totalAccepted;

    public final boolean hasConnection() {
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
    public final boolean canAccept() {
        return state != State.LISTENING || hasConnection();
    }

    public final int listen(int backlog) {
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
            int errno = SocketErrors.getErrno(e);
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

    /**
     * Only for one that listens.
     *
     * @param dontWait false to wait in Java for a connection
     * @param timeoutMillis how long it waits then, 0 for no limit
     * @return null when none came
     */
    public final TcpChannel accept(boolean dontWait, long timeoutMillis) throws IOException {
        long startNanos = System.nanoTime();
        while (!hasConnection()) {
            if (dontWait || waitTimesOut(SelectionKey.OP_ACCEPT, startNanos, timeoutMillis)) {
                return null;
            }
        }
        TcpChannel connection = createAccepted(accepted);
        accepted = null;
        return connection;
    }

    public final int bind(InetSocketAddress address) throws IOException {
        if (server != null || channel.getLocalAddress() != null) {
            return -UnixEmulator.EINVAL;
        }
        channel.bind(address);
        boundAddress = (InetSocketAddress) channel.getLocalAddress();
        return 0;
    }

    /**
     * @return null when the socket is not connected.
     */
    public final InetSocketAddress getRemoteAddress() throws IOException {
        return isConnected() ? (InetSocketAddress) channel.getRemoteAddress() : null;
    }

    public final InetSocketAddress getLocalAddress() throws IOException {
        InetSocketAddress address = (InetSocketAddress) (server == null ? channel.getLocalAddress() : server.getLocalAddress());
        return address == null ? new InetSocketAddress(0) : address; // not bound
    }

    /**
     * The guest gave up a connection that was started.
     */
    protected void onConnectCancelled() {
        state = State.CLOSED;
        connect = Connect.NOT_CALLED;
        error = UnixEmulator.ECONNRESET;
    }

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
                onConnectCancelled();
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

    public final <T> void setOption(SocketOption<T> option, T value) throws IOException {
        options.put(option, value);
        if (server == null) {
            channel.setOption(option, value);
        } else {
            setServerOption(option, value);
        }
    }

    /**
     * @return what the guest set, null when it did not
     */
    @SuppressWarnings("unchecked")
    public final <T> T getOption(SocketOption<T> option) {
        return (T) options.get(option);
    }

    @Override
    public final String toString() {
        return String.valueOf(server == null ? channel : server);
    }
}
