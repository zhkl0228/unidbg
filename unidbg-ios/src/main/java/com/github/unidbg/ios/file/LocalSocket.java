package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.DarwinInode;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.ios.DarwinSyscallHandler;
import com.github.unidbg.ios.kevent.KQueue;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.DataQueue;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.SocketOption;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.Iterator;
import java.util.List;
import java.util.function.ToIntFunction;

/**
 * A socket for AF_UNIX: one of a socketpair, or one that others find by a path. All of them are in the guest.
 */
public final class LocalSocket extends SocketIO {

    private static final Logger log = LoggerFactory.getLogger(LocalSocket.class);

    private static final int STREAM_SIZE = 8192;
    private static final int STREAM_LOW_WATER = 2048;
    private static final int MAX_MESSAGE_SIZE = 2048;
    private static final int MESSAGES_SIZE = 4096;

    /**
     * How many buffers of the kernel each socket gets: data, a name and a control message take one each.
     */
    private static final int STREAM_BUFFERS = 128;
    private static final int MESSAGES_BUFFERS = 64;

    private static final int LOCAL_PEERCRED = 1;
    private static final int LOCAL_PEERPID = 2;
    private static final int LOCAL_PEEREPID = 3;
    private static final int LOCAL_PEERUUID = 4;
    private static final int LOCAL_PEEREUUID = 5;

    private static final int SOMAXCONN = 128;

    private static final String NAME_SERVICE = "/var/run/mDNSResponder";

    private static final int PATH_OFFSET = 2; // in a sockaddr_un, behind the size and the family
    private static final int MAX_ADDRESS_SIZE = 255;
    private static final byte[] NO_NAME = new byte[16]; // a sockaddr_un without a path
    private static final byte[] NO_SENDER = new byte[0];

    static {
        NO_NAME[0] = (byte) NO_NAME.length;
        NO_NAME[1] = AF_LOCAL;
    }

    /**
     * @param messages true for SOCK_DGRAM, false for SOCK_STREAM
     */
    public static LocalSocket[] createPair(Emulator<DarwinFileIO> emulator, boolean messages) {
        LocalSocket first = new LocalSocket(emulator, messages);
        LocalSocket second = new LocalSocket(emulator, messages);
        first.connectTo(second);
        return new LocalSocket[]{first, second};
    }

    private final Emulator<DarwinFileIO> emulator;
    private final boolean messages;
    private final DataQueue incoming = new DataQueue();
    private final Deque<Record> records = new ArrayDeque<>(); // each message, or what was sent with files on a connection
    private byte[] receivedControl;
    private byte[] name = NO_NAME;
    private DarwinInode file; // which others find it by
    private LocalSocket peer; // null without a connection, and once the other one is closed
    private NameService service; // which has this end instead of the guest
    private boolean connected; // for connections: there is or was one
    private final List<LocalSocket> connectedSockets = new ArrayList<>(); // for messages: those that have this one as the peer
    private int backlog; // 0 when it does not listen
    private final Deque<LocalSocket> connections = new ArrayDeque<>(); // that were not accepted yet
    private boolean inputEnded, outputEnded;
    private int error;
    private int sendSize;
    private long totalReceived; // the number of writes, or of connections

    /**
     * @param messages true for SOCK_DGRAM, false for SOCK_STREAM
     */
    public LocalSocket(Emulator<DarwinFileIO> emulator, boolean messages) {
        super(messages ? MAX_MESSAGE_SIZE : STREAM_SIZE, messages ? MESSAGES_SIZE : STREAM_SIZE);
        this.emulator = emulator;
        this.messages = messages;
        this.sendSize = messages ? MAX_MESSAGE_SIZE : STREAM_SIZE;
    }

    /**
     * What the kernel has in front of data. On a connection a receive ends where the next one starts, and data that is sent
     * behind it alone belongs to it.
     */
    private static final class Record {
        private final long start; // the position in all of the data
        private final byte[] sender; // empty on a connection
        private final List<DarwinFileIO> files; // null without a control message

        private Record(long start, byte[] sender, List<DarwinFileIO> files) {
            this.start = start;
            this.sender = sender;
            this.files = files;
        }

        private int size() {
            return sender.length + (files == null ? 0 : getControlSize(files));
        }

        private int getBuffers() {
            return 1 + (sender.length == 0 ? 0 : 1) + (files == null ? 0 : 1);
        }
    }

    private static int getControlSize(List<DarwinFileIO> files) {
        return CMSGHDR_SIZE + files.size() * 4;
    }

    private long getPosition() {
        return incoming.getTotalWritten() - incoming.available();
    }

    private boolean isAtRecord() {
        return !records.isEmpty() && records.element().start == getPosition();
    }

    private boolean hasNextRecord() {
        return records.size() > (isAtRecord() ? 1 : 0);
    }

    /**
     * @return how much data there is before the next record starts
     */
    private int getRecordSize() {
        Iterator<Record> iterator = records.iterator();
        if (isAtRecord()) {
            iterator.next();
        }
        return iterator.hasNext() ? (int) (iterator.next().start - getPosition()) : incoming.available();
    }

    private void addRecord(byte[] data, int length, byte[] sender, List<DarwinFileIO> files) {
        records.add(new Record(incoming.getTotalWritten(), sender, files));
        incoming.add(data, 0, length);
        if (files != null) {
            getSyscallHandler().keepFiles(files);
        }
    }

    /**
     * Takes the control message in front of the data, when there is one. The guest gets descriptors for its files also when
     * it does not ask for them, but a peek does not tell which.
     */
    private void receiveControl(boolean peek) {
        List<DarwinFileIO> files = records.element().files;
        if (files == null) {
            return;
        }
        ByteBuffer control = allocate(getControlSize(files));
        control.putInt(control.capacity()).putInt(SOL_SOCKET).putInt(SCM_RIGHTS);
        for (DarwinFileIO file : files) {
            control.putInt(peek ? 0 : getSyscallHandler().receiveFile(file));
        }
        receivedControl = control.array();
    }

    @Override
    public byte[] getReceivedControl() {
        return receivedControl;
    }

    private void dropRecords() {
        List<Record> dropped = new ArrayList<>(records);
        records.clear();
        for (Record record : dropped) {
            if (record.files != null) {
                getSyscallHandler().dropFiles(record.files);
            }
        }
    }

    private void setPeer(LocalSocket peer) {
        this.peer = peer;
        if (messages) {
            peer.connectedSockets.add(this);
        } else {
            connected = true;
        }
    }

    @Override
    public void close() {
        super.close();

        if (file != null) {
            file.onSocketClosed();
        }
        for (LocalSocket connection : connections) {
            connection.close();
        }
        connections.clear();
        backlog = 0;
        LocalSocket peer = this.peer;
        disconnect();
        if (peer != null && !messages) {
            peer.onPeerClosed();
        }
        for (LocalSocket socket : connectedSockets) {
            socket.onPeerClosed();
        }
        connectedSockets.clear();
        inputEnded = true;
        outputEnded = true;
        dropRecords();
    }

    private void disconnect() {
        if (peer != null) {
            peer.connectedSockets.remove(this);
            peer = null;
        }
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
        dropRecords();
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

    /**
     * @return 0, or a negative errno
     */
    private static int checkAddress(Pointer addr, int addrlen) {
        if (addrlen > MAX_ADDRESS_SIZE) {
            return -UnixEmulator.ENAMETOOLONG;
        }
        if (addrlen < PATH_OFFSET) {
            return -UnixEmulator.EINVAL;
        }
        short family = getFamily(addr);
        return family == AF_UNSPEC || family == AF_LOCAL ? 0 : -UnixEmulator.EAFNOSUPPORT;
    }

    /**
     * @return what is before the first zero, which need not be there
     */
    private static String getPath(byte[] address) {
        int end = PATH_OFFSET;
        while (end < address.length && address[end] != 0) {
            end++;
        }
        return new String(address, PATH_OFFSET, end - PATH_OFFSET, StandardCharsets.UTF_8);
    }

    private DarwinSyscallHandler getSyscallHandler() {
        return (DarwinSyscallHandler) emulator.getSyscallHandler();
    }

    @Override
    public int bind(Pointer addr, int addrlen) {
        int ret = checkAddress(addr, addrlen);
        if (ret != 0) {
            return ret;
        }
        if (file != null || addrlen == PATH_OFFSET) {
            return -UnixEmulator.EINVAL;
        }
        byte[] address = addr.getByteArray(0, addrlen);
        address[0] = (byte) addrlen; // whatever the guest has there
        String path = getSyscallHandler().getPath(emulator, getPath(address));
        log.debug("bind path={}, {}", path, this);
        FileResult<DarwinFileIO> result = emulator.getFileSystem().open(path, IOConstants.O_RDWR | IOConstants.O_CREAT | IOConstants.O_EXCL);
        if (!result.isSuccess()) {
            return result.errno == UnixEmulator.EEXIST ? -UnixEmulator.EADDRINUSE : -result.errno;
        }
        file = result.io.getInode(emulator);
        file.makeSocket(this, getSyscallHandler().applyMask(0777));
        name = address;
        return 0;
    }

    /**
     * @param call is made with the socket that has the address
     * @return what the call returns, or the negative errno of why there is none
     */
    private int find(Pointer addr, int addrlen, ToIntFunction<LocalSocket> call) {
        int ret = checkAddress(addr, addrlen);
        if (ret != 0) {
            return ret;
        }
        if (addrlen == PATH_OFFSET) {
            return -UnixEmulator.EINVAL;
        }
        String path = getSyscallHandler().getPath(emulator, getPath(addr.getByteArray(0, addrlen)));
        log.debug("find path={}, {}", path, this);
        FileResult<DarwinFileIO> result = getSyscallHandler().lookup(emulator, path);
        if (!result.isSuccess()) {
            return -result.errno;
        }
        if (!(result.io instanceof SimpleFileIO) || !result.io.getInode(emulator).isSocket()) {
            return -UnixEmulator.ENOTSOCK;
        }
        LocalSocket socket = result.io.getInode(emulator).getSocket();
        if (socket == null) {
            return -UnixEmulator.ECONNREFUSED;
        }
        return socket.messages == messages ? call.applyAsInt(socket) : -UnixEmulator.EPROTOTYPE;
    }

    @Override
    public int connect(Pointer addr, int addrlen) {
        if (isListening()) {
            return -UnixEmulator.EOPNOTSUPP;
        }
        if (connected) {
            return -UnixEmulator.EISCONN;
        }
        disconnect(); // also when it does not find another peer
        int ret = find(addr, addrlen, socket -> {
            if (messages) {
                setPeer(socket);
                return 0;
            }
            return socket.addConnection(this);
        });
        if (ret == -UnixEmulator.ENOENT && !messages && NAME_SERVICE.equals(getPath(addr.getByteArray(0, addrlen)))) {
            LocalSocket connection = new LocalSocket(emulator, false);
            connection.service = new NameService(connection, ((DarwinSyscallHandler) emulator.getSyscallHandler())::getPrimaryInterface);
            connectTo(connection);
            return 0;
        }
        return ret;
    }

    private void connectTo(LocalSocket socket) {
        setPeer(socket);
        socket.setPeer(this);
    }

    /**
     * Data can be sent on the connection before this accepts it.
     */
    private int addConnection(LocalSocket client) {
        if (connections.size() >= backlog) { // 0 when it does not listen
            return -UnixEmulator.ECONNREFUSED;
        }
        LocalSocket connection = new LocalSocket(emulator, false);
        connection.inheritOptions(this);
        connection.sendSize = sendSize;
        connection.name = name;
        client.connectTo(connection);
        connections.add(connection);
        totalReceived++;
        return 0;
    }

    @Override
    public int listen(int backlog) {
        if (messages || file == null || connected) {
            return super.listen(backlog);
        }
        this.backlog = backlog <= 0 || backlog > SOMAXCONN ? SOMAXCONN : backlog;
        return 0;
    }

    @Override
    public boolean isListening() {
        return backlog != 0;
    }

    @Override
    public boolean canAccept() {
        return !isListening() || !connections.isEmpty();
    }

    @Override
    public SocketIO accept(Pointer addr, Pointer addrlen) {
        if (!canAccept()) { // it did not wait, as it only does with the thread dispatcher
            throw new IllegalStateException("No connection yet, and only another thread of the guest can make one: call setEnableThreadDispatcher(true)");
        }
        LocalSocket connection = connections.poll();
        if (connection == null) {
            return null;
        }
        connection.oflags = oflags; // the other options are those from when it was made
        if (addr != null) {
            writeAddress(connection.getPeerName(), addr, addrlen);
        }
        return connection;
    }

    private byte[] getPeerName() {
        return peer == null ? NO_NAME : peer.name;
    }

    @Override
    protected boolean hasSpace() {
        if (messages) {
            return peer == null || peer.canTakeMessage(0); // without a peer there is an error, or an address
        }
        return peer != null && !peer.inputEnded && getStreamSpace() >= getLowWater();
    }

    private int getLowWater() {
        return Math.min(STREAM_LOW_WATER, sendSize);
    }

    private int getStreamSpace() {
        return peer.getBuffers() < STREAM_BUFFERS ? sendSize - peer.getQueueSize() : 0;
    }

    /**
     * How much is taken, also by what is in front of the data.
     */
    private int getQueueSize() {
        int size = incoming.available();
        for (Record record : records) {
            size += record.size();
        }
        return size;
    }

    private int getBuffers() {
        int buffers = 0;
        for (Record record : records) {
            buffers += record.getBuffers();
        }
        return buffers;
    }

    /**
     * @param size with what is in front of the data, 0 to ask for any message
     */
    private boolean canTakeMessage(int size) {
        int queueSize = getQueueSize();
        return getBuffers() < MESSAGES_BUFFERS && queueSize < MESSAGES_SIZE && queueSize + size <= MESSAGES_SIZE;
    }

    @Override
    protected boolean refusesUrgentData() {
        return true;
    }

    /**
     * @param control a struct cmsghdr with the descriptors behind it, or null
     * @param files gets what the descriptors stand for
     * @return 0, or a negative errno
     */
    private int getFiles(byte[] control, List<DarwinFileIO> files) {
        if (control == null) {
            return 0;
        }
        ByteBuffer buffer = ByteBuffer.wrap(control).order(ByteOrder.LITTLE_ENDIAN);
        if (buffer.getInt() != control.length || buffer.getInt() != SOL_SOCKET || buffer.getInt() != SCM_RIGHTS) {
            return -UnixEmulator.EINVAL;
        }
        if (buffer.remaining() % 4 != 0) {
            throw new UnsupportedOperationException(Inspector.inspectString(control, "The kernel panics when somebody receives this"));
        }
        while (buffer.hasRemaining()) {
            DarwinFileIO file = getSyscallHandler().getFileIO(buffer.getInt());
            if (file == null) {
                return -UnixEmulator.EBADF;
            }
            if (file instanceof KQueue) {
                return -UnixEmulator.EINVAL;
            }
            files.add(file);
        }
        return 0;
    }

    @Override
    protected int send(byte[] data, boolean dontWait, Pointer dest_addr, int addrlen) {
        return sendWithControl(data, null, dontWait, dest_addr, addrlen);
    }

    /**
     * @param control can be null
     */
    @Override
    protected int sendWithControl(byte[] data, byte[] control, boolean dontWait, Pointer dest_addr, int addrlen) {
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(data, "write " + this));
        }
        if (outputEnded) {
            return -UnixEmulator.EPIPE;
        }
        if (messages) {
            return sendMessage(data, control, dest_addr, addrlen);
        }
        if (peer == null) {
            return -UnixEmulator.ENOTCONN;
        }
        if (peer.inputEnded) {
            return data.length; // nobody gets it
        }
        int controlSize = control == null ? 0 : control.length;
        int space = dontWait ? getStreamSpace() : Integer.MAX_VALUE;
        if (space - controlSize < data.length && (space < getLowWater() || space < controlSize)) {
            return -UnixEmulator.EAGAIN;
        }
        List<DarwinFileIO> files = control == null ? null : new ArrayList<>();
        int ret = getFiles(control, files);
        if (ret != 0) {
            return ret;
        }
        int length = Math.min(data.length, space - controlSize);
        peer.totalReceived++;
        if (files != null && peer.service == null) {
            peer.addRecord(data, length, NO_SENDER, files);
            return length;
        }
        peer.incoming.add(data, 0, length);
        if (peer.service != null) {
            if (files != null) {
                peer.service.onFiles(files);
            }
            peer.service.onInput(peer.incoming);
        }
        return length;
    }

    /**
     * It never waits for space.
     */
    private int sendMessage(byte[] data, byte[] control, Pointer dest_addr, int addrlen) {
        if (error != 0) {
            return -takeError();
        }
        if (peer == null && dest_addr == null) {
            return -UnixEmulator.EDESTADDRREQ;
        }
        if (data.length > sendSize) {
            return -UnixEmulator.EMSGSIZE;
        }
        if (peer != null && dest_addr != null) {
            return -UnixEmulator.EISCONN;
        }
        List<DarwinFileIO> files = control == null ? null : new ArrayList<>();
        int ret = getFiles(control, files);
        if (ret != 0) {
            return ret;
        }
        return dest_addr == null ? peer.addMessage(data, name, files) : find(dest_addr, addrlen, socket -> socket.addMessage(data, name, files));
    }

    private int addMessage(byte[] data, byte[] sender, List<DarwinFileIO> files) {
        if (inputEnded) {
            return -UnixEmulator.EINVAL;
        }
        if (!canTakeMessage(data.length + sender.length + (files == null ? 0 : getControlSize(files)))) {
            return -UnixEmulator.ENOBUFS;
        }
        totalReceived++;
        addRecord(data, data.length, sender, files);
        return data.length;
    }

    @Override
    protected int receive(Pointer buf, int len, boolean peek, Pointer src_addr, Pointer addrlen) {
        receivedControl = null;
        if (messages) {
            return receiveMessage(buf, len, peek, src_addr, addrlen);
        }
        if (!connected) {
            return -UnixEmulator.ENOTCONN;
        }
        if (len == 0 && !isAtRecord()) {
            return 0;
        }
        checkInput();
        int size = Math.min(len, getRecordSize());
        if (isAtRecord()) {
            receiveControl(peek);
            if (!peek) {
                records.remove();
            }
        }
        byte[] data = incoming.read(size, peek);
        writeData(buf, data);
        writeNoAddress(addrlen); // a connection does not tell where the data is from
        return data.length;
    }

    /**
     * @return the size of the message, also when that is more
     */
    private int receiveMessage(Pointer buf, int len, boolean peek, Pointer src_addr, Pointer addrlen) {
        checkInput();
        if (error != 0 && incoming.count() == 0) {
            return -takeError();
        }
        if (incoming.count() == 0) {
            writeNoAddress(addrlen);
            return 0; // the end
        }
        int size = incoming.getFirstSize();
        writeData(buf, incoming.read(Math.min(len, size), true));
        if (src_addr != null) {
            writeAddress(records.element().sender, src_addr, addrlen);
        }
        receiveControl(peek);
        if (!peek) {
            incoming.removeFirst();
            records.remove();
        }
        return size;
    }

    private static void writeNoAddress(Pointer addrlen) {
        if (addrlen != null) {
            addrlen.setInt(0, 0);
        }
    }

    private void writeData(Pointer buf, byte[] data) {
        buf.write(0, data, 0, data.length);
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(data, "read " + this));
        }
    }

    @Override
    public boolean canRead() {
        return hasInput() || inputEnded || !messages && !connected; // which gives an error
    }

    /**
     * What is in front of the data counts as well.
     */
    @Override
    protected boolean canRead(int count) {
        return getQueueSize() >= count || hasNextRecord() || inputEnded || !connected;
    }

    @Override
    protected boolean isReceiveOver() {
        return !records.isEmpty() || super.isReceiveOver();
    }

    @Override
    protected boolean hasInput() {
        if (isListening()) {
            return !connections.isEmpty();
        }
        return messages ? incoming.count() > 0 || error != 0 : getQueueSize() > 0; // a write of nothing is no input
    }

    @Override
    protected int available() {
        return getQueueSize();
    }

    @Override
    protected int getNextSize() {
        return messages ? Math.max(incoming.getFirstSize(), 0) : incoming.available();
    }

    @Override
    public boolean hasInput(long lowWaterMark) {
        return isListening() || incoming.available() >= Math.min(lowWaterMark, getReceiveBufferSize());
    }

    @Override
    public long getInputSize() {
        return isListening() ? connections.size() : incoming.available(); // of all messages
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
    protected int getBlockSize() {
        return sendSize;
    }

    @Override
    protected <V> void setHostOption(SocketOption<V> option, V value) {
        if (option == StandardSocketOptions.SO_SNDBUF) {
            sendSize = (Integer) value;
        }
    }

    @Override
    public int setsockopt(int level, int optname, Pointer optval, int optlen) {
        return level == SOL_SOCKET ? super.setsockopt(level, optname, optval, optlen) : -UnixEmulator.EOPNOTSUPP;
    }

    /**
     * Any level but SOL_SOCKET has those of SOL_LOCAL.
     */
    @Override
    public int getsockopt(int level, int optname, Pointer optval, Pointer optlen) {
        if (level == SOL_SOCKET) {
            return super.getsockopt(level, optname, optval, optlen);
        }
        switch (optname) {
            case LOCAL_PEERCRED:
                if (!connected) {
                    return messages ? -UnixEmulator.EINVAL : -UnixEmulator.ENOTCONN;
                }
                // a struct xucred: the version, the user, and the number of groups of the 16 that follow
                return writeOption(allocate(76).putInt(0).putInt(0).putInt(1), optval, optlen);
            case LOCAL_PEERPID:
            case LOCAL_PEEREPID:
                return peer == null ? -UnixEmulator.ENOTCONN : writeOption(allocate(4).putInt(emulator.getPid()), optval, optlen);
            case LOCAL_PEERUUID:
            case LOCAL_PEEREUUID:
                return super.getsockopt(level, optname, optval, optlen); // which fails
            default:
                return -UnixEmulator.EOPNOTSUPP;
        }
    }

    @Override
    public int getsockname(Pointer addr, Pointer addrlen) {
        writeAddress(name, addr, addrlen);
        return 0;
    }

    @Override
    public int getpeername(Pointer addr, Pointer addrlen) {
        if (inputEnded && outputEnded) {
            return -UnixEmulator.EINVAL;
        }
        if (peer == null) {
            return -UnixEmulator.ENOTCONN;
        }
        writeAddress(peer.name, addr, addrlen);
        return 0;
    }

    @Override
    public String toString() {
        return "LocalSocket@" + Integer.toHexString(hashCode()) + (name == NO_NAME ? "" : "[" + getPath(name) + "]");
    }

}
