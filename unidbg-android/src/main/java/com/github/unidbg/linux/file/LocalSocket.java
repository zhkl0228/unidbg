package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.linux.syscall.Credentials;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.LimitedFileIO;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * A socket of AF_LOCAL, both ends of which are in the process of the guest, unless a {@link Service} answers.
 */
public class LocalSocket extends SocketIO implements LimitedFileIO {

    private static final Logger log = LoggerFactory.getLogger(LocalSocket.class);

    private static final int PATH_OFFSET = 2; // in a struct sockaddr_un, behind the family
    private static final int MAX_ADDRESS_SIZE = 110;
    private static final int SOMAXCONN = 128;

    /**
     * What a program of the system does at the other end.
     */
    public interface Service {
        /**
         * @return null for no answer
         */
        byte[] handle(byte[] request) throws IOException;
    }

    /**
     * @param type SOCK_STREAM, SOCK_DGRAM or SOCK_SEQPACKET
     */
    public static LocalSocket[] createPair(Emulator<?> emulator, int type) {
        LocalSocket first = new LocalSocket(emulator, type);
        LocalSocket second = new LocalSocket(emulator, type);
        first.connectTo(second);
        second.connectTo(first);
        return new LocalSocket[]{first, second};
    }

    private final Emulator<?> emulator;
    private final int type;
    private final boolean messages;
    /**
     * False for SOCK_DGRAM, where a socket does not learn that the other one was closed or shut down before it writes to it.
     */
    private final boolean hasConnections;
    private final Incoming incoming;

    private byte[] name = {}; // sun_path, with the zero that ends a path
    private Inode file; // for a name in the file system
    private LocalSocket peer; // where messages go to, or the other end of the connection
    private Service service; // in place of it
    private boolean connected; // for connections: there is or was one
    private int backlog = -1; // -1 when it does not listen
    private final Deque<LocalSocket> connections = new ArrayDeque<>(); // that were not accepted yet
    private long totalConnections;
    private boolean outputEnded, closed;
    private int error;
    private int sendSize = SocketBuffer.DEFAULT_SIZE;

    /**
     * @param type SOCK_STREAM, SOCK_DGRAM or SOCK_SEQPACKET
     */
    public LocalSocket(Emulator<?> emulator, int type) {
        super(AF_LOCAL, type);
        this.emulator = emulator;
        this.type = type;
        this.messages = type != SOCK_STREAM;
        this.hasConnections = type != SOCK_DGRAM;
        this.incoming = new Incoming(messages);
    }

    /**
     * The data with what else came with it, for each chunk.
     */
    private final class Incoming extends SocketBuffer {

        private final Deque<Ancillary> ancillaries = new ArrayDeque<>();
        private Ancillary next;

        private Incoming(boolean messages) {
            super(messages);
        }

        private int write(byte[] data, Ancillary ancillary, boolean limited) {
            next = ancillary;
            return write(data, limited);
        }

        /**
         * Of data that takes several chunks, or several calls, the first one has the files.
         */
        @Override
        public void add(byte[] data, int offset, int length) {
            getSyscallHandler().keepFiles(next.getFiles());
            ancillaries.add(next.take(false));
            super.add(data, offset, length);
        }

        @Override
        protected void onRemoved(Chunk chunk) {
            ancillaries.remove();
            super.onRemoved(chunk);
        }

        /**
         * @return how much a receive on a connection takes: it ends with the first chunk that has files
         */
        private int getSize(int count) {
            int size = 0;
            Iterator<Ancillary> iterator = ancillaries.iterator();
            for (Chunk chunk : chunks) {
                size += chunk.length();
                if (size >= count || iterator.next().hasFiles()) {
                    break;
                }
            }
            return Math.min(size, count);
        }

        /**
         * @param size how much the receive takes. Of a chunk that it takes in part the rest has no files any more.
         * @param peek whether nothing changes
         * @return what came with it
         */
        private Ancillary takeAncillary(int size, boolean peek) {
            Ancillary ancillary = null;
            Iterator<Chunk> iterator = chunks.iterator();
            for (Ancillary current : ancillaries) {
                ancillary = current;
                size -= iterator.next().length();
                if (size <= 0) {
                    break;
                }
            }
            return Objects.requireNonNull(ancillary).take(peek);
        }

        private List<AndroidFileIO> takeFiles() {
            List<AndroidFileIO> files = new ArrayList<>();
            ancillaries.forEach(ancillary -> files.addAll(ancillary.getFiles()));
            clear();
            return files;
        }
    }

    private AndroidSyscallHandler getSyscallHandler() {
        return (AndroidSyscallHandler) emulator.getSyscallHandler();
    }

    private void connectTo(LocalSocket socket) {
        peer = socket;
        connected = true;
        socket.incoming.setKeptSize(sendSize);
        Credentials credentials = getSyscallHandler().getCredentials();
        socket.setPeer(emulator.getPid(), credentials.getUid(), credentials.getGid());
    }

    @Override
    public boolean hasMessages() {
        return messages;
    }

    private boolean isUnconnected() {
        return hasConnections && !connected && backlog < 0;
    }

    @Override
    protected int takeError() {
        int error = this.error;
        this.error = 0;
        return error;
    }

    @Override
    public void close() {
        closed = true;
        if (file != null) {
            file.onSocketClosed();
        } else if (name.length > 0) {
            getSyscallHandler().getSocketNames().remove(type, name, this);
        }
        for (LocalSocket connection : connections) {
            connection.peer.error = UnixEmulator.ECONNRESET;
            connection.close();
        }
        connections.clear();
        if (hasConnections && peer != null) {
            if (incoming.count() > 0) {
                peer.error = UnixEmulator.ECONNRESET;
            }
            peer.incoming.end();
            peer.outputEnded = true;
        }
        clearIncoming();
        incoming.end();
    }

    private void clearIncoming() {
        getSyscallHandler().dropFiles(incoming.takeFiles());
    }

    @Override
    public int shutdown(int how) {
        if (how < SHUT_RD || how > SHUT_RDWR) {
            return -UnixEmulator.EINVAL;
        }
        if (how != SHUT_WR) {
            incoming.end();
            if (hasConnections && peer != null) {
                peer.outputEnded = true;
            }
        }
        if (how != SHUT_RD) {
            outputEnded = true;
            if (hasConnections && peer != null) {
                peer.incoming.end();
            }
        }
        return 0;
    }

    // Names

    /**
     * @return sun_path of the address, with a zero behind a path, or null when it is not the address of a local socket
     */
    private static byte[] getName(Pointer addr, int addrlen) {
        if (addrlen <= PATH_OFFSET || addrlen > MAX_ADDRESS_SIZE || addr.getShort(0) != AF_LOCAL) {
            return null;
        }
        byte[] name = addr.getByteArray(PATH_OFFSET, addrlen - PATH_OFFSET);
        if (isAbstract(name)) {
            return name;
        }
        int end = 0;
        while (end < name.length && name[end] != 0) {
            end++;
        }
        return Arrays.copyOf(name, end + 1);
    }

    private static boolean isAbstract(byte[] name) {
        return name[0] == 0;
    }

    /**
     * @param name an abstract one gives what is behind its first zero
     */
    private static String getPath(byte[] name) {
        return isAbstract(name) ? new String(name, 1, name.length - 1, StandardCharsets.UTF_8) : new String(name, 0, name.length - 1, StandardCharsets.UTF_8);
    }

    private static String toString(byte[] name) {
        return isAbstract(name) ? "@" + getPath(name) : getPath(name);
    }

    private static void writeAddress(byte[] name, Pointer addr, Pointer addrlen) {
        byte[] address = new byte[PATH_OFFSET + name.length];
        address[0] = AF_LOCAL; // a little endian short
        System.arraycopy(name, 0, address, PATH_OFFSET, name.length);
        addr.write(0, address, 0, Math.min(addrlen.getInt(0), address.length));
        addrlen.setInt(0, address.length);
    }

    @Override
    public int getsockname(Pointer addr, Pointer addrlen) {
        writeAddress(name, addr, addrlen);
        return 0;
    }

    @Override
    public int getpeername(Pointer addr, Pointer addrlen) {
        if (peer == null && service == null) {
            return -UnixEmulator.ENOTCONN;
        }
        writeAddress(peer == null ? serviceName : peer.name, addr, addrlen);
        return 0;
    }

    @Override
    public int bind(Pointer addr, int addrlen) {
        if (addrlen == PATH_OFFSET && addr.getShort(0) == AF_LOCAL) {
            bindToAny();
            return 0;
        }
        byte[] name = getName(addr, addrlen);
        if (name == null || this.name.length > 0) {
            return -UnixEmulator.EINVAL;
        }
        log.debug("bind name={}, {}", toString(name), this);
        int ret = isAbstract(name) ? getSyscallHandler().getSocketNames().add(type, name, this) ? 0 : -UnixEmulator.EADDRINUSE : makeFile(getPath(name));
        if (ret == 0) {
            this.name = name;
        }
        return ret;
    }

    private void bindToAny() {
        if (name.length == 0) {
            name = getSyscallHandler().getSocketNames().addAny(type, this);
        }
    }

    @SuppressWarnings("unchecked")
    private Emulator<AndroidFileIO> getEmulator() {
        return (Emulator<AndroidFileIO>) emulator;
    }

    private int makeFile(String path) {
        FileResult<AndroidFileIO> result = getEmulator().getFileSystem().open(getSyscallHandler().getPath(getEmulator(), path), IOConstants.O_RDWR | IOConstants.O_CREAT | IOConstants.O_EXCL);
        if (!result.isSuccess()) {
            return result.errno == UnixEmulator.EEXIST ? -UnixEmulator.EADDRINUSE : -result.errno;
        }
        file = result.io.getInode(emulator);
        file.create(getSyscallHandler().applyMask(0777));
        file.makeSocket(this);
        result.io.close();
        return 0;
    }

    /**
     * What a call finds by an address.
     */
    private static final class Target {
        private final LocalSocket socket;
        private final Service service;
        private final int error; // negative, 0 when there is one of the others

        private Target(LocalSocket socket, Service service, int error) {
            this.socket = socket;
            this.service = service;
            this.error = error;
        }

        private static Target failed(int errno) {
            return new Target(null, null, -errno);
        }
    }

    private Target find(byte[] name) {
        Service service = findService(getPath(name));
        if (service != null) {
            return new Target(null, service, 0);
        }
        Target target = isAbstract(name) ? toTarget(getSyscallHandler().getSocketNames().find(type, name)) : findFile(getPath(name));
        if (target.error != 0) {
            log.info("The local socket {} cannot be reached, the call fails with errno {}. Override createLocalSocketIO of AndroidSyscallHandler for one that answers in Java: LR={}", toString(name), -target.error, emulator.getContext().getLRPointer());
        }
        return target;
    }

    private static Target toTarget(LocalSocket socket) {
        return socket == null ? Target.failed(UnixEmulator.ECONNREFUSED) : new Target(socket, null, 0);
    }

    private Target findFile(String path) {
        FileResult<AndroidFileIO> result = getSyscallHandler().lookup(getEmulator(), getSyscallHandler().getPath(getEmulator(), path));
        if (!result.isSuccess()) {
            return Target.failed(result.errno == UnixEmulator.ENOENT && SYSTEM_SOCKETS.contains(path) ? UnixEmulator.EACCES : result.errno);
        }
        Inode inode = result.io.getInode(emulator);
        Target target = toTarget(inode == null ? null : inode.getSocket());
        return target.error == 0 && target.socket.type != type ? Target.failed(UnixEmulator.EPROTOTYPE) : target;
    }

    /**
     * Those of Android 4.4 to 6.0 that an app may not connect to.
     */
    private static final Set<String> SYSTEM_SOCKETS = new HashSet<>();

    static {
        for (String name : new String[]{"adbd", "cryptd", "dumpstate", "fwmarkd", "installd", "lmkd", "logd", "logdr", "mdns", "mdnsd", "mtpd", "netd", "property_service", "racoon", "rild",
                "rild-debug", "sap_uim_socket1", "vold", "zygote", "zygote_secondary"}) {
            SYSTEM_SOCKETS.add("/dev/socket/" + name);
        }
    }

    /**
     * @param path of the socket, or an abstract name without its first zero
     * @return what answers in place of a program, null for nothing
     */
    protected Service findService(String path) {
        return null;
    }

    // Connections

    private byte[] serviceName;

    @Override
    public int connect(Pointer addr, int addrlen) {
        if (!hasConnections && addrlen >= PATH_OFFSET && addr.getShort(0) == AF_UNSPEC) {
            setReceiver(null);
            return 0;
        }
        byte[] name = getName(addr, addrlen);
        if (name == null) {
            return -UnixEmulator.EINVAL;
        }
        log.debug("connect name={}, {}", toString(name), this);
        bindForCredentials();
        Target target = find(name);
        if (target.error != 0) {
            return target.error;
        }
        if (target.service != null) {
            if (hasConnections && connected) {
                return -UnixEmulator.EISCONN;
            }
            service = target.service;
            serviceName = name;
            setPeer(INIT_PID, ROOT, ROOT);
            connected = true;
            return 0;
        }
        if (hasConnections) {
            return connectToServer(target.socket);
        }
        if (target.socket.isClosedTo(this)) {
            return -UnixEmulator.EPERM;
        }
        setReceiver(target.socket);
        return 0;
    }

    /**
     * Who asks for the credentials gets a name, by which others can tell it.
     */
    private void bindForCredentials() {
        if (isFlagSet(SO_PASSCRED)) {
            bindToAny();
        }
    }

    /**
     * @return whether it only takes messages from another one
     */
    private boolean isClosedTo(LocalSocket sender) {
        return peer != null && peer != sender;
    }

    /**
     * What came from the last one is lost.
     */
    private void setReceiver(LocalSocket socket) {
        LocalSocket last = peer;
        service = null;
        peer = socket;
        if (last != null && last != socket) {
            onDisconnected(last);
        }
    }

    private void onDisconnected(LocalSocket last) {
        if (incoming.count() > 0) {
            clearIncoming();
            if (!last.closed && last.peer == this) {
                last.error = UnixEmulator.ECONNRESET;
            }
        }
    }

    private int connectToServer(LocalSocket server) {
        if (!server.isListening() || server.incoming.isEnded()) {
            return -UnixEmulator.ECONNREFUSED;
        }
        if (server.connections.size() > server.backlog) {
            return -UnixEmulator.EAGAIN;
        }
        if (connected) {
            return -UnixEmulator.EISCONN;
        }
        if (isListening()) {
            return -UnixEmulator.EINVAL;
        }
        LocalSocket connection = new LocalSocket(emulator, type);
        connection.name = server.name;
        connectTo(connection);
        connection.connectTo(this);
        server.connections.add(connection);
        server.totalConnections++;
        return 0;
    }

    @Override
    public int listen(int backlog) {
        if (!hasConnections) {
            return -UnixEmulator.EOPNOTSUPP;
        }
        if (name.length == 0 || connected) {
            return -UnixEmulator.EINVAL;
        }
        this.backlog = backlog < 0 || backlog > SOMAXCONN ? SOMAXCONN : backlog;
        return 0;
    }

    @Override
    protected boolean isListening() {
        return backlog >= 0;
    }

    @Override
    public int checkAccept() {
        if (!hasConnections) {
            return -UnixEmulator.EOPNOTSUPP;
        }
        return isListening() && (!incoming.isEnded() || !connections.isEmpty()) ? 0 : -UnixEmulator.EINVAL;
    }

    @Override
    public AndroidFileIO accept(Pointer addr, Pointer addrlen) {
        if (connections.isEmpty()) {
            if (incoming.isEnded()) { // while it waited
                emulator.getMemory().setErrno(UnixEmulator.EINVAL);
                return null;
            }
            throw new IllegalStateException("No connection yet, and only another thread of the guest can make one: call setEnableThreadDispatcher(true)");
        }
        LocalSocket connection = connections.remove();
        connection.inheritCredentialsOption(this);
        if (addr != null) {
            writeAddress(connection.peer.name, addr, addrlen);
        }
        return connection;
    }

    // Sending

    private LocalSocket waitedFor; // the queue that was full

    @Override
    public int write(byte[] data) {
        return write(data, false);
    }

    @Override
    public int write(byte[] data, boolean dontWait) {
        return send(data, new Ancillary(), dontWait, null, 0);
    }

    @Override
    public int sendto(byte[] data, int flags, Pointer dest_addr, int addrlen) {
        return sendMessage(data, new Ancillary(), flags, dest_addr, addrlen);
    }

    @Override
    public int readControl(Emulator<?> emulator, byte[] control, Ancillary ancillary) {
        return ancillary.read(emulator, control);
    }

    /**
     * @param ancillary has no files any more once some of the data is sent
     */
    @Override
    public int sendMessage(byte[] data, Ancillary ancillary, int flags, Pointer dest_addr, int addrlen) {
        if ((flags & MSG_OOB) != 0) {
            return -UnixEmulator.EOPNOTSUPP;
        }
        return send(data, ancillary, (flags & MSG_DONTWAIT) != 0, addrlen == 0 ? null : dest_addr, addrlen);
    }

    private int send(byte[] data, Ancillary ancillary, boolean dontWait, Pointer dest_addr, int addrlen) {
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(data, "write " + this));
        }
        Credentials credentials = getSyscallHandler().getCredentials();
        ancillary.setCredentials(emulator.getPid(), credentials.getUid(), credentials.getGid());
        ancillary.setSender(name);
        return hasConnections ? sendOnConnection(data, ancillary, dontWait, dest_addr) : sendDatagram(data, ancillary, dontWait, dest_addr, addrlen);
    }

    private int sendOnConnection(byte[] data, Ancillary ancillary, boolean dontWait, Pointer dest_addr) {
        if (dest_addr != null && !messages) {
            return connected ? -UnixEmulator.EISCONN : -UnixEmulator.EOPNOTSUPP;
        }
        if (messages && error != 0) {
            return -takeError();
        }
        if (!connected) {
            return -UnixEmulator.ENOTCONN;
        }
        if (outputEnded) {
            return -UnixEmulator.EPIPE;
        }
        return service == null ? peer.incoming.write(data, ancillary, dontWait) : ask(service, serviceName, data);
    }

    private static final int INIT_PID = 1, ROOT = 0; // a service counts as a part of init

    /**
     * @param name of the socket that the service has
     */
    private int ask(Service service, byte[] name, byte[] data) {
        try {
            byte[] answer = service.handle(data);
            if (answer != null) {
                Ancillary ancillary = new Ancillary();
                ancillary.setCredentials(INIT_PID, ROOT, ROOT);
                ancillary.setSender(name);
                incoming.write(answer, ancillary, false);
            }
            return data.length;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private int sendDatagram(byte[] data, Ancillary ancillary, boolean dontWait, Pointer dest_addr, int addrlen) {
        byte[] name = dest_addr == null ? null : getName(dest_addr, addrlen);
        if (dest_addr != null && name == null) {
            return -UnixEmulator.EINVAL;
        }
        if (dest_addr == null && peer == null && service == null) {
            return -UnixEmulator.ENOTCONN;
        }
        bindForCredentials();
        if (error != 0) {
            return -takeError();
        }
        if (outputEnded) {
            return -UnixEmulator.EPIPE;
        }
        Target target = name == null ? new Target(peer, service, 0) : find(name);
        if (target.error != 0) {
            return target.error;
        }
        if (target.service != null) {
            return ask(target.service, name == null ? serviceName : name, data);
        }
        LocalSocket receiver = target.socket;
        if (receiver.closed) {
            setReceiver(null);
            return -UnixEmulator.ECONNREFUSED;
        }
        if (receiver.isClosedTo(this)) {
            return -UnixEmulator.EPERM;
        }
        if (receiver.isFullFor(this)) {
            waitedFor = receiver;
            if (!dontWait) {
                throw new IllegalStateException("The queue is full, and only another thread of the guest can read from it: call setEnableThreadDispatcher(true)");
            }
            return -UnixEmulator.EAGAIN;
        }
        waitedFor = null;
        receiver.incoming.setKeptSize(sendSize);
        return receiver.incoming.write(data, ancillary, dontWait);
    }

    private static final int ANDROID_5 = 21, ANDROID_16 = 36;

    /**
     * There is only a limit for the number of messages from others than its peer: /proc/sys/net/unix/max_dgram_qlen.
     */
    private boolean isFullFor(LocalSocket sender) {
        int sdk = getSyscallHandler().getSdk();
        return peer != sender && incoming.count() > (sdk < ANDROID_5 ? 10 : sdk < ANDROID_16 ? 300 : 2400);
    }

    @Override
    public boolean canWrite() {
        if (waitedFor != null) {
            return waitedFor.closed || waitedFor.incoming.isEnded() || !waitedFor.isFullFor(this);
        }
        return isWritable() || outputEnded || error != 0 || peer.incoming.isEnded();
    }

    /**
     * @return whether poll reports space
     */
    private boolean isWritable() {
        return peer == null || peer.incoming.hasSpace() && (hasConnections || !peer.isFullFor(this));
    }

    @Override
    public boolean raisesSignal(int count) {
        return !messages && count == 0;
    }

    /**
     * The other end was closed with what it did not read, which is an error, or it does not take any more.
     */
    @Override
    public int takeErrorOfWait() {
        return messages ? 0 : error == 0 ? UnixEmulator.EPIPE : takeError();
    }

    // Receiving

    private Ancillary.Received received;

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        return receive(backend, buffer, count, 0, null, null);
    }

    @Override
    public int recvfrom(Backend backend, Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        return receive(backend, buf, len, flags, src_addr, addrlen);
    }

    /**
     * What else came is lost.
     */
    private int receive(Backend backend, Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        int size = receiveMessage(backend, buf, len, flags, src_addr, addrlen);
        if (size >= 0 && received != null) {
            received.drop();
        }
        return size;
    }

    @Override
    public int checkReceive(int flags) {
        return (flags & MSG_OOB) == 0 ? super.checkReceive(flags) : -UnixEmulator.EOPNOTSUPP;
    }

    @Override
    public int receiveMessage(Backend backend, Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        received = null;
        if (isListening() || isUnconnected()) {
            return messages ? -UnixEmulator.ENOTCONN : -UnixEmulator.EINVAL;
        }
        if (!canRead()) {
            throw new IllegalStateException("Nothing to read yet, and only another thread of the guest can write: call setEnableThreadDispatcher(true)");
        }
        if (incoming.count() == 0 || messages && error != 0) {
            writeNoAddress(addrlen);
            return -takeError();
        }
        boolean peek = (flags & MSG_PEEK) != 0;
        int length = messages ? incoming.getFirstSize() : incoming.getSize(len);
        Ancillary ancillary = incoming.takeAncillary(messages ? 0 : length, peek);
        byte[] data = incoming.read(Math.min(len, length), peek || messages);
        if (messages && !peek) {
            incoming.removeFirst();
        }
        buf.write(0, data, 0, data.length);
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(data, "read " + this));
        }
        received = new Ancillary.Received(emulator, ancillary, peek);
        if (src_addr != null && ancillary.getSender().length > 0) {
            writeAddress(ancillary.getSender(), src_addr, addrlen);
        } else {
            writeNoAddress(addrlen);
        }
        return messages && (flags & MSG_TRUNC) != 0 ? length : data.length;
    }

    private static void writeNoAddress(Pointer addrlen) {
        if (addrlen != null) {
            addrlen.setInt(0, 0);
        }
    }

    @Override
    public int writeControl(Pointer control, Pointer controlSize, boolean closeOnExec) {
        int size = controlSize.getInt(0);
        controlSize.setInt(0, 0);
        if (received == null) {
            return 0;
        }
        received.write(control, size, isFlagSet(SO_PASSCRED), closeOnExec);
        controlSize.setInt(0, received.getWritten());
        return received.isTruncated() ? MSG_CTRUNC : 0;
    }

    /**
     * A peek only gives what is there.
     */
    @Override
    public boolean waitsForAll(int flags) {
        return super.waitsForAll(flags) && (flags & MSG_PEEK) == 0;
    }

    @Override
    public boolean isReceiveOver() {
        return received != null && received.hasFiles();
    }

    @Override
    protected int available() {
        return hasConnections ? incoming.available() : Math.max(incoming.getFirstSize(), 0);
    }

    @Override
    public boolean canRead() {
        return isListening() ? !connections.isEmpty() || incoming.isEnded() : incoming.canRead() || error != 0 || isUnconnected();
    }

    @Override
    public int getPollEvents() {
        int events = !isListening() && isWritable() ? POLLOUT : 0;
        if (isListening() ? !connections.isEmpty() : incoming.canRead()) {
            events |= POLLIN;
        }
        if (incoming.isEnded()) {
            events |= POLLIN | POLLRDHUP;
        }
        if (incoming.isEnded() && outputEnded || isUnconnected()) {
            events |= POLLHUP;
        }
        return error == 0 ? events : events | POLLERR;
    }

    @Override
    public long getTotalInput() {
        return incoming.getTotalInput() + totalConnections;
    }

    @Override
    public long getTotalSpace() {
        return peer == null ? 0 : peer.incoming.getTotalSpace();
    }

    @Override
    protected void setSendBufferSize(int size) {
        sendSize = SocketBuffer.toKept(size, SocketBuffer.MIN_SIZE);
        if (peer != null) {
            peer.incoming.setKeptSize(sendSize);
        }
    }

    @Override
    public String toString() {
        return getPath() + (name.length == 0 ? "" : "[" + toString(name) + "]");
    }

}
