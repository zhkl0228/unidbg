package com.github.unidbg.ios.file;

import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.DataQueue;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.SocketOption;
import java.net.StandardSocketOptions;

/**
 * One of the two sockets of a socketpair.
 */
public final class PairedSocket extends SocketIO {

    private static final Logger log = LoggerFactory.getLogger(PairedSocket.class);

    private static final int STREAM_SIZE = 8192;
    private static final int STREAM_LOW_WATER = 2048;
    private static final int MAX_MESSAGE_SIZE = 2048;
    private static final int MESSAGES_SIZE = 4096;
    private static final int MAX_MESSAGES = 32;

    private static final byte[] NAME = new byte[16]; // a sockaddr_un without a path

    static {
        NAME[0] = (byte) NAME.length;
        NAME[1] = AF_LOCAL;
    }

    /**
     * @param messages true for SOCK_DGRAM, false for SOCK_STREAM
     */
    public static PairedSocket[] createPair(boolean messages) {
        PairedSocket first = new PairedSocket(messages);
        PairedSocket second = new PairedSocket(messages);
        first.peer = second;
        second.peer = first;
        return new PairedSocket[]{first, second};
    }

    private final boolean messages;
    private final DataQueue incoming = new DataQueue();
    private PairedSocket peer; // null once one of the two is closed
    private boolean inputEnded, outputEnded;
    private int error;
    private int sendSize;
    private long totalReceived; // the number of writes

    private PairedSocket(boolean messages) {
        super(messages ? MAX_MESSAGE_SIZE : STREAM_SIZE, messages ? MESSAGES_SIZE : STREAM_SIZE);
        this.messages = messages;
        this.sendSize = messages ? MAX_MESSAGE_SIZE : STREAM_SIZE;
    }

    @Override
    public void close() {
        if (peer != null) {
            peer.onPeerClosed();
            peer = null;
        }
        inputEnded = true;
        outputEnded = true;
    }

    private void onPeerClosed() {
        peer = null;
        if (messages) {
            error = UnixEmulator.ECONNRESET;
        } else {
            inputEnded = true;
            outputEnded = true;
        }
    }

    @Override
    public boolean hasMessages() {
        return messages;
    }

    @Override
    protected boolean isConnected() {
        return peer != null;
    }

    @Override
    protected boolean isInputEnded() {
        return inputEnded;
    }

    @Override
    protected boolean isOutputEnded() {
        return outputEnded;
    }

    @Override
    protected void endInput() {
        incoming.clear();
        inputEnded = true;
    }

    @Override
    protected void endOutput() {
        outputEnded = true;
        if (!messages) {
            peer.inputEnded = true;
        }
    }

    @Override
    protected int takeError() {
        int error = this.error;
        this.error = 0;
        return error;
    }

    @Override
    protected boolean hasSpace() {
        if (peer == null) {
            return true; // which gives an error
        }
        return messages ? peer.canTakeMessage(0) : !peer.inputEnded && getStreamSpace() >= Math.min(STREAM_LOW_WATER, sendSize);
    }

    private int getStreamSpace() {
        return sendSize - peer.incoming.available();
    }

    /**
     * How much is taken: a message has the name of the sender in front of it.
     */
    private int getQueueSize() {
        return incoming.available() + incoming.count() * NAME.length;
    }

    private boolean canTakeMessage(int length) {
        return incoming.count() < MAX_MESSAGES && getQueueSize() < MESSAGES_SIZE &&
                (length == 0 || getQueueSize() + length + NAME.length <= MESSAGES_SIZE);
    }

    @Override
    protected int send(byte[] data, boolean dontWait, Pointer dest_addr, int addrlen) {
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(data, "write " + this));
        }
        if (outputEnded) {
            return -UnixEmulator.EPIPE;
        }
        if (messages) {
            return sendMessage(data, dest_addr);
        }
        if (peer.inputEnded) {
            return data.length; // nobody gets it
        }
        int length = dontWait ? Math.min(data.length, getStreamSpace()) : data.length;
        if (length < data.length && length < Math.min(STREAM_LOW_WATER, sendSize)) {
            return -UnixEmulator.EAGAIN;
        }
        peer.totalReceived++;
        peer.incoming.add(data, 0, length);
        return length;
    }

    /**
     * It never waits for space.
     */
    private int sendMessage(byte[] data, Pointer dest_addr) {
        if (error != 0) {
            return -takeError();
        }
        if (peer == null) {
            return -UnixEmulator.EDESTADDRREQ;
        }
        if (dest_addr != null) {
            return -UnixEmulator.EISCONN;
        }
        if (data.length > sendSize) {
            return -UnixEmulator.EMSGSIZE;
        }
        if (peer.inputEnded) {
            return -UnixEmulator.EINVAL;
        }
        if (!peer.canTakeMessage(data.length)) {
            return -UnixEmulator.ENOBUFS;
        }
        peer.totalReceived++;
        peer.incoming.add(data, 0, data.length);
        return data.length;
    }

    @Override
    protected int receive(Pointer buf, int len, boolean peek, Pointer src_addr, Pointer addrlen) {
        if (len == 0 && !messages) {
            return 0;
        }
        checkInput();
        if (!hasData() && error != 0) {
            return -takeError();
        }
        byte[] data;
        int size;
        if (messages && hasData()) {
            size = incoming.getFirstSize();
            data = incoming.read(Math.min(len, size), true);
            if (!peek) {
                incoming.removeFirst();
            }
        } else {
            data = incoming.read(len, peek);
            size = data.length;
        }
        buf.write(0, data, 0, data.length);
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(data, "read " + this));
        }
        if (messages && src_addr != null) {
            writeAddress(NAME, src_addr, addrlen);
        } else if (addrlen != null) {
            addrlen.setInt(0, 0); // a stream does not tell where the data is from
        }
        return size;
    }

    @Override
    public boolean canRead() {
        return hasInput() || inputEnded;
    }

    private boolean hasData() {
        return messages ? incoming.count() > 0 : incoming.available() > 0;
    }

    @Override
    protected boolean hasInput() {
        return hasData() || error != 0;
    }

    @Override
    protected int available() {
        return messages ? getQueueSize() : incoming.available();
    }

    @Override
    protected int getNextSize() {
        return messages ? Math.max(incoming.getFirstSize(), 0) : incoming.available();
    }

    @Override
    public long getInputSize() {
        return incoming.available(); // of all messages
    }

    @Override
    public long getOutputSpace() {
        return messages || peer == null ? sendSize : getStreamSpace();
    }

    @Override
    public int getPendingError() {
        return error;
    }

    @Override
    public long getTotalInput() {
        return totalReceived;
    }

    @Override
    public long getTotalSpace() {
        return peer == null ? 0 : peer.incoming.getTotalWritten() - peer.incoming.available();
    }

    @Override
    protected <V> void setHostOption(SocketOption<V> option, V value) {
        if (option == StandardSocketOptions.SO_SNDBUF) {
            sendSize = (Integer) value;
        }
    }

    @Override
    public int connect(Pointer addr, int addrlen) {
        return -UnixEmulator.EISCONN;
    }

    @Override
    public int getsockname(Pointer addr, Pointer addrlen) {
        writeAddress(NAME, addr, addrlen);
        return 0;
    }

    @Override
    public int getpeername(Pointer addr, Pointer addrlen) {
        if (peer == null) {
            return -UnixEmulator.EINVAL;
        }
        return getsockname(addr, addrlen);
    }

    @Override
    public String toString() {
        return "PairedSocket@" + Integer.toHexString(hashCode());
    }

}
