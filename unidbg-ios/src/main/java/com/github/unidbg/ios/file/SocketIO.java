package com.github.unidbg.ios.file;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.ios.DarwinErrno;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.TcpChannel;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.SocketOption;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

public abstract class SocketIO extends StreamFileIO implements DarwinFileIO {

    private static final Logger log = LoggerFactory.getLogger(SocketIO.class);

    public static final short AF_UNSPEC = 0;
    public static final short AF_LOCAL = 1; // AF_UNIX
    public static final short AF_INET = 2;
    public static final short AF_INET6 = 30;
    public static final short AF_ROUTE = 17;		/* Internal Routing Protocol */
    public static final short AF_LINK =		18;		/* Link layer interface */
    public static final short AF_SYSTEM = 32;

    public static final int SOCK_STREAM = 1;
    public static final int SOCK_DGRAM = 2;
    public static final int SOCK_RAW = 3;

    public static final int IPPROTO_ICMP = 1;
    public static final int IPPROTO_TCP = 6;

    static final int SOL_SOCKET = 0xffff;
    static final int SCM_RIGHTS = 1;
    public static final int CMSGHDR_SIZE = 12;

    private static final int SO_REUSEADDR = 0x4;
    private static final int SO_KEEPALIVE = 0x8;
    private static final int SO_DONTROUTE = 0x10;
    private static final int SO_BROADCAST = 0x20;
    private static final int SO_LINGER = 0x80;
    private static final int SO_REUSEPORT = 0x200;
    private static final int SO_SNDBUF = 0x1001;
    private static final int SO_RCVBUF = 0x1002;
    private static final int SO_SNDTIMEO = 0x1005;
    private static final int SO_RCVTIMEO = 0x1006;
    private static final int SO_ERROR = 0x1007;
    private static final int SO_TYPE = 0x1008;
    private static final int SO_NREAD = 0x1020;
    private static final int SO_NOSIGPIPE = 0x1022;
    private static final int SO_NWRITE = 0x1024;
    private static final int SO_TRAFFIC_CLASS = 0x1086;
    private static final int SO_DEFUNCTOK = 0x1100;
    private static final int SO_ISDEFUNCT = 0x1101;
    private static final int SO_NECP_ATTRIBUTES = 0x1109;
    private static final int SO_NECP_CLIENTUUID = 0x1111;
    private static final int SO_CONNECTION_IDLE = 0x1137;
    private static final int SO_NOWAKEFROMSLEEP = 0x10000;
    private static final int SO_NOAPNFALLBK = 0x20000;

    private static final int TCP_NODELAY = 1;
    private static final int TCP_MAXSEG = 2;
    private static final int TCP_KEEPALIVE = 0x10;
    private static final int TCP_CONNECTIONTIMEOUT = 0x20;
    private static final int TCP_KEEPINTVL = 0x101;
    private static final int TCP_KEEPCNT = 0x102;
    private static final int TCP_NOTSENT_LOWAT = 0x201;

    private static final int MSG_OOB = 0x1;
    static final int MSG_PEEK = 0x2;
    public static final int MSG_TRUNC = 0x10; // a read takes it, and does nothing about it
    public static final int MSG_CTRUNC = 0x20;
    public static final int MSG_WAITALL = 0x40;
    public static final int MSG_DONTWAIT = 0x80;
    public static final int MSG_NOSIGNAL = 0x80000;

    /**
     * What the guest set, or what they are before it does.
     */
    private final Map<Integer, Integer> options = new HashMap<>();
    private final Map<Integer, Integer> tcpOptions = new HashMap<>();
    private long lingerOption; // struct linger
    private long sendTimeoutMicros;
    private long receiveTimeoutMicros;

    protected SocketIO(int sendBufferSize, int receiveBufferSize) {
        super(IOConstants.O_RDWR);
        for (int option : new int[]{SO_REUSEADDR, SO_KEEPALIVE, SO_DONTROUTE, SO_BROADCAST, SO_REUSEPORT, SO_NOSIGPIPE, SO_TRAFFIC_CLASS, SO_DEFUNCTOK, SO_NOWAKEFROMSLEEP, SO_NOAPNFALLBK, SO_CONNECTION_IDLE}) {
            options.put(option, 0);
        }
        options.put(SO_SNDBUF, sendBufferSize);
        options.put(SO_RCVBUF, receiveBufferSize);
        tcpOptions.put(TCP_NODELAY, 0);
        tcpOptions.put(TCP_MAXSEG, 512); // without a connection
        tcpOptions.put(TCP_KEEPALIVE, 7200);
        tcpOptions.put(TCP_CONNECTIONTIMEOUT, 0);
        tcpOptions.put(TCP_KEEPINTVL, 75);
        tcpOptions.put(TCP_KEEPCNT, 8);
        tcpOptions.put(TCP_NOTSENT_LOWAT, 0);
    }

    /**
     * The kernel may take it from a process that is suspended, as it is by default for the internet.
     */
    protected final void setDefunctOk() {
        options.put(SO_DEFUNCTOK, 1);
    }

    /**
     * An accepted connection has what was set for the listener, except for the timeouts.
     */
    protected final void inheritOptions(SocketIO listener) {
        options.putAll(listener.options);
        tcpOptions.putAll(listener.tcpOptions);
        lingerOption = listener.lingerOption;
        oflags = listener.oflags;
    }

    @Override
    public final boolean isSocket() {
        return true;
    }

    protected static short getFamily(Pointer addr) {
        return addr.getByte(1); // behind the size
    }

    /**
     * @return whether each write is a message of its own, of which a read that is too short loses the rest
     */
    public boolean hasMessages() {
        return false;
    }

    /**
     * @return the errno of what went wrong since the last call, which gives it once, else 0. One of {@link UnixEmulator}
     */
    protected abstract int takeError();

    /**
     * @return whether there is another end, or will be once a connection that was started is there
     */
    protected abstract boolean isConnected();

    /**
     * What EVFILT_SOCK tells as data, unless there is an error.
     */
    public static final int SOCKEV_CONNECTED = 0x1;
    public static final int SOCKEV_DISCONNECTED = 0x2;

    /**
     * @return SOCKEV_CONNECTED, SOCKEV_DISCONNECTED, or 0 before there was a connection
     */
    public int getConnectionState() {
        return isConnected() ? SOCKEV_CONNECTED : isInputEnded() && isOutputEnded() ? SOCKEV_DISCONNECTED : 0;
    }

    protected abstract void endInput();

    protected abstract void endOutput();

    /**
     * Has the socket of the host know an option too, when that means something for it.
     */
    protected <V> void setHostOption(SocketOption<V> option, V value) throws IOException {
    }

    /**
     * @param dest_addr null to send to the other end of a connection
     */
    protected abstract int send(byte[] data, boolean dontWait, Pointer dest_addr, int addrlen);

    /**
     * @param src_addr gets where the data is from, unless it is null
     * @return how much was read, or the size of the message, also when that is more
     */
    protected abstract int receive(Pointer buf, int len, boolean peek, Pointer src_addr, Pointer addrlen);

    private boolean closed;

    /**
     * Ends the calls of other threads that still wait for it.
     */
    @Override
    public void close() {
        closed = true;
    }

    protected final boolean isClosed() {
        return closed;
    }

    protected final boolean isNonBlock() {
        return (oflags & IOConstants.O_NONBLOCK) != 0;
    }

    @Override
    public int write(byte[] data, boolean dontWait) {
        return closed ? -UnixEmulator.EBADF : send(data, dontWait, null, 0);
    }

    @Override
    public int sendto(byte[] data, int flags, Pointer dest_addr, int addrlen) {
        return sendMessage(data, null, flags, dest_addr, addrlen);
    }

    /**
     * @param control a struct cmsghdr with what is behind it, null to send the data alone
     */
    public final int sendMessage(byte[] data, byte[] control, int flags, Pointer dest_addr, int addrlen) {
        if ((flags & MSG_OOB) != 0 && refusesUrgentData()) {
            return -UnixEmulator.EOPNOTSUPP;
        }
        if ((flags & ~(MSG_DONTWAIT | MSG_NOSIGNAL)) != 0) {
            throw new AbstractMethodError(Inspector.inspectString(data, "sendto " + this + ", flags=0x" + Integer.toHexString(flags) + ", dest_addr=" + dest_addr + ", addrlen=" + addrlen));
        }
        if (closed) {
            return -UnixEmulator.EBADF;
        }
        boolean dontWait = (flags & MSG_DONTWAIT) != 0;
        return control == null ? send(data, dontWait, dest_addr, addrlen) : sendWithControl(data, control, dontWait, dest_addr, addrlen);
    }

    protected int sendWithControl(byte[] data, byte[] control, boolean dontWait, Pointer dest_addr, int addrlen) {
        throw new UnsupportedOperationException(Inspector.inspectString(control, "Control data for " + this));
    }

    /**
     * @return whether it is known to fail with MSG_OOB: only TCP has such data
     */
    protected boolean refusesUrgentData() {
        return false;
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        return Math.min(receiveMessage(buffer, count, 0, null, null), count);
    }

    /**
     * @param flags those of the guest for a receive
     * @return 0, or the negative errno that it fails with
     */
    public final int checkReceive(int flags) {
        if ((flags & MSG_OOB) != 0 && refusesUrgentData()) {
            return -UnixEmulator.EOPNOTSUPP;
        }
        if ((flags & ~(MSG_PEEK | MSG_TRUNC | MSG_WAITALL | MSG_DONTWAIT | MSG_NOSIGNAL)) != 0) {
            throw new AbstractMethodError("receive " + this + ", flags=0x" + Integer.toHexString(flags));
        }
        return 0;
    }

    /**
     * @param flags those that {@link #checkReceive} has seen
     * @return how much was read, or the size of the message, also when that is more
     */
    public final int receiveMessage(Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        return closed ? -UnixEmulator.EBADF : receive(buf, len, (flags & MSG_PEEK) != 0, src_addr, addrlen);
    }

    /**
     * @return the control message that came with what was received last, or null
     */
    public byte[] getReceivedControl() {
        return null;
    }

    final int getReceiveBufferSize() {
        return options.get(SO_RCVBUF);
    }

    /**
     * For a connection, whether a receive that is to give as many bytes has something to give at once: all of them, or less
     * when no more of them can come.
     */
    protected boolean canRead(int count) {
        throw new AbstractMethodError(getClass().getName());
    }

    /**
     * @return whether a receive that has taken all there was, and wants more, gets no more
     */
    protected boolean isReceiveOver() {
        return (isInputEnded() || getPendingError() != 0) && available() == 0; // in this order, as the last data may come in between
    }

    @Override
    public boolean raisesSignal(int count) {
        return options.get(SO_NOSIGPIPE) == 0;
    }

    @Override
    public final long getSendTimeout() {
        return toMillis(sendTimeoutMicros);
    }

    @Override
    public final long getReceiveTimeout() {
        return toMillis(receiveTimeoutMicros);
    }

    private static long toMillis(long micros) {
        return (micros + 999) / 1000; // 0 is no limit
    }

    @Override
    public int bind(Pointer addr, int addrlen) {
        throw new AbstractMethodError("bind " + this + ": " + Inspector.inspectString(addr.getByteArray(0, addrlen), "addr"));
    }

    @Override
    public int getsockname(Pointer addr, Pointer addrlen) {
        throw new AbstractMethodError("getsockname " + this);
    }

    @Override
    public int getpeername(Pointer addr, Pointer addrlen) {
        throw new AbstractMethodError("getpeername " + this);
    }

    @Override
    public int listen(int backlog) {
        return hasMessages() ? -UnixEmulator.EOPNOTSUPP : -UnixEmulator.EINVAL;
    }

    /**
     * @return whether it takes connections
     */
    public boolean isListening() {
        return false;
    }

    /**
     * @return whether an accept has something to give at once: a connection or an error
     */
    public boolean canAccept() {
        return true;
    }

    /**
     * @param addr gets where the connection is from, unless it is null
     * @return null when there is none: the socket does not listen, or does not wait
     */
    public SocketIO accept(Pointer addr, Pointer addrlen) {
        return null;
    }

    @Override
    public int shutdown(int how) {
        if (how < TcpChannel.SHUT_RD || how > TcpChannel.SHUT_RDWR) {
            return -UnixEmulator.EINVAL;
        }
        if (!isConnected()) {
            return -UnixEmulator.ENOTCONN;
        }
        if (how != TcpChannel.SHUT_WR) {
            if (isInputEnded()) {
                return -UnixEmulator.ENOTCONN; // also for SHUT_RDWR, which leaves the output as it is
            }
            endInput();
        }
        if (how != TcpChannel.SHUT_RD) {
            if (isOutputEnded()) {
                return -UnixEmulator.ENOTCONN;
            }
            endOutput();
        }
        return 0;
    }

    @Override
    public int setsockopt(int level, int optname, Pointer optval, int optlen) {
        if (isInputEnded() && isOutputEnded()) {
            return -UnixEmulator.EINVAL;
        }
        try {
            switch (level) {
                case SOL_SOCKET:
                    if (optname == SO_TRAFFIC_CLASS && isUnknownTrafficClass(optval.getInt(0))) {
                        return -UnixEmulator.EINVAL;
                    }
                    if (setSocketOption(optname, optval)) {
                        return 0;
                    }
                    break;
                case IPPROTO_TCP:
                    if (tcpOptions.containsKey(optname)) {
                        tcpOptions.put(optname, optval.getInt(0));
                        if (optname == TCP_NODELAY) {
                            setHostOption(StandardSocketOptions.TCP_NODELAY, optval.getInt(0) != 0);
                        }
                        return 0;
                    }
                    break;
                default:
                    Integer result = setInternetOption(level, optname, optval, optlen);
                    if (result != null) {
                        return result;
                    }
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }

        log.warn("setsockopt level=0x{}, optname=0x{}, optval={}, optlen={}", Integer.toHexString(level), Integer.toHexString(optname), optval, optlen);
        return 0;
    }

    /**
     * Those of IPPROTO_IP and IPPROTO_IPV6 only mean something for a socket of the internet.
     *
     * @return 0, a negative errno, or null for an option that is not known here
     */
    Integer setInternetOption(int level, int optname, Pointer optval, int optlen) throws IOException {
        return null;
    }

    /**
     * @return the negative errno for an option that the socket cannot have, else 0
     */
    int checkInternetOption(int level, int optname) {
        return 0;
    }

    /**
     * @return null for an option that is not known here
     */
    ByteBuffer getInternetOption(int optname) {
        return null;
    }

    /**
     * There are ten, from SO_TC_BE 0 to SO_TC_CTL 900.
     */
    private static boolean isUnknownTrafficClass(int value) {
        return value < 0 || value > 900 || value % 100 != 0;
    }

    private boolean setSocketOption(int optname, Pointer optval) throws IOException {
        switch (optname) {
            case SO_RCVTIMEO:
                receiveTimeoutMicros = getMicros(optval);
                return true;
            case SO_SNDTIMEO:
                sendTimeoutMicros = getMicros(optval);
                return true;
            case SO_LINGER:
                lingerOption = optval.getLong(0);
                setHostOption(StandardSocketOptions.SO_LINGER, optval.getInt(0) == 0 ? -1 : optval.getInt(4));
                return true;
            case SO_NECP_ATTRIBUTES: // such as the domain, for the network policies
            case SO_NECP_CLIENTUUID: // which of their clients has it, for the statistics
                return true;
        }
        if (!options.containsKey(optname)) {
            return false;
        }
        int value = optval.getInt(0);
        options.put(optname, value);
        switch (optname) {
            case SO_REUSEADDR:
                setHostOption(StandardSocketOptions.SO_REUSEADDR, value != 0);
                break;
            case SO_KEEPALIVE:
                setHostOption(StandardSocketOptions.SO_KEEPALIVE, value != 0);
                break;
            case SO_BROADCAST:
                setHostOption(StandardSocketOptions.SO_BROADCAST, value != 0);
                break;
            case SO_SNDBUF:
                setHostOption(StandardSocketOptions.SO_SNDBUF, value);
                break;
            case SO_RCVBUF:
                setHostOption(StandardSocketOptions.SO_RCVBUF, value);
                break;
        }
        return true;
    }

    /**
     * @param timeval of 64-bit code
     */
    private static long getMicros(Pointer timeval) {
        return TimeUnit.SECONDS.toMicros(timeval.getLong(0)) + timeval.getInt(8);
    }

    protected static ByteBuffer allocate(int size) {
        return ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
    }

    private static ByteBuffer toTimeval(long micros) {
        return allocate(16).putLong(micros / 1000000).putLong(micros % 1000000);
    }

    @Override
    public int getsockopt(int level, int optname, Pointer optval, Pointer optlen) {
        ByteBuffer value = null;
        if (level == SOL_SOCKET) {
            value = getSocketOption(optname);
        } else if (level == IPPROTO_TCP && tcpOptions.containsKey(optname)) {
            int option = tcpOptions.get(optname);
            value = allocate(4).putInt(optname == TCP_NODELAY && option != 0 ? 4 : option); // TF_NODELAY
        }
        if (InternetOptions.isLevel(level)) {
            int result = checkInternetOption(level, optname);
            if (result != 0) {
                return result;
            }
            value = getInternetOption(optname);
        }
        if (value == null) {
            log.warn("getsockopt fails with ENOPROTOOPT for an unknown option: level=0x{}, optname=0x{}, optlen={}, socket={}", Integer.toHexString(level), Integer.toHexString(optname), optlen.getInt(0), this);
            return -UnixEmulator.ENOPROTOOPT;
        }
        return writeOption(value, optval, optlen);
    }

    protected static int writeOption(ByteBuffer value, Pointer optval, Pointer optlen) {
        int size = Math.min(optlen.getInt(0), value.capacity());
        optval.write(0, value.array(), 0, size);
        optlen.setInt(0, size);
        return 0;
    }

    private ByteBuffer getSocketOption(int optname) {
        switch (optname) {
            case SO_ERROR:
                return allocate(4).putInt(DarwinErrno.fromLinux(takeError()));
            case SO_TYPE:
                return allocate(4).putInt(hasMessages() ? SOCK_DGRAM : SOCK_STREAM);
            case SO_NREAD:
                return allocate(4).putInt(getNextSize());
            case SO_NWRITE:
            case SO_ISDEFUNCT:
                return allocate(4).putInt(0);
            case SO_LINGER:
                return allocate(8).putLong(lingerOption);
            case SO_RCVTIMEO:
                return toTimeval(receiveTimeoutMicros);
            case SO_SNDTIMEO:
                return toTimeval(sendTimeoutMicros);
            case SO_NOSIGPIPE:
            case SO_DEFUNCTOK:
                return allocate(4).putInt(options.get(optname) == 0 ? 0 : 1);
            case SO_SNDBUF:
            case SO_RCVBUF:
            case SO_TRAFFIC_CLASS:
                return allocate(4).putInt(options.get(optname));
        }
        // the others are flags, and give their own bit
        return options.containsKey(optname) ? allocate(4).putInt(options.get(optname) == 0 ? 0 : optname) : null;
    }

    /**
     * @return how much the next read could give
     */
    protected int getNextSize() {
        return available();
    }

    /**
     * For messages, of which only the next one is known, the low water mark does not count.
     */
    @Override
    public boolean hasInput(long lowWaterMark) {
        return true;
    }

    /**
     * There is as much space as the buffer has for all but connections of AF_UNIX. Their buffer shrinks by what it holds, and
     * the low water mark with it.
     */
    @Override
    public boolean hasSpace(long lowWaterMark) {
        return true;
    }

    @Override
    public long getInputSize() {
        return getNextSize();
    }

    @Override
    public long getOutputSpace() {
        return options.get(SO_SNDBUF);
    }

    /**
     * Gives the guest as much of a sockaddr as it has space for, and the size of all of it.
     */
    protected static void writeAddress(byte[] address, Pointer addr, Pointer addrlen) {
        addr.write(0, address, 0, Math.min(addrlen.getInt(0), address.length));
        addrlen.setInt(0, address.length);
    }

    @Override
    protected int getMode() {
        return IO.S_IFSOCK | 0666;
    }

    @Override
    protected int getBlockSize() {
        return options.get(SO_RCVBUF);
    }

}
