package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.BaseInode;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.apache.commons.codec.binary.Hex;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.TimeUnit;

public abstract class SocketIO extends BaseAndroidFileIO implements AndroidFileIO {

    private static final Logger log = LoggerFactory.getLogger(SocketIO.class);

    public static final short AF_UNSPEC = 0;
    public static final short AF_LOCAL = 1; // AF_UNIX
    public static final short AF_INET = 2;
    public static final short AF_INET6 = 10;
    public static final short AF_NETLINK = 16;
    public static final short AF_ROUTE = 17;		/* Internal Routing Protocol */
    public static final short AF_LINK =		18;		/* Link layer interface */

    protected static final int IPV4_ADDR_LEN = 16;
    protected static final int IPV6_ADDR_LEN = 28;

    public static final int SOCK_TYPE_MASK = 0xf; // the rest are SOCK_NONBLOCK and SOCK_CLOEXEC
    public static final int SOCK_STREAM = 1;
    public static final int SOCK_DGRAM = 2;
    public static final int SOCK_RAW = 3;
    public static final int SOCK_SEQPACKET = 5;

    static final int IPPROTO_IP = 0;
    public static final int IPPROTO_ICMP = 1;
    public static final int IPPROTO_TCP = 6;
    public static final int IPPROTO_UDP = 17;
    public static final int IPPROTO_ICMPV6 = 58;

    protected static final int SOL_SOCKET = 1;

    private static final int SO_REUSEADDR = 2;
    private static final int SO_ERROR = 4;
    private static final int SO_BROADCAST = 6;
    static final int SO_SNDBUF = 7;
    static final int SO_RCVBUF = 8;
    private static final int SO_KEEPALIVE = 9;
    private static final int SO_LINGER = 13;
    private static final int SO_PEERCRED = 17;
    private static final int SO_RCVTIMEO = 20;
    private static final int SO_SNDTIMEO = 21;
    private static final int SO_ACCEPTCONN = 30;

    static final int SHUT_RD = 0;
    static final int SHUT_WR = 1;
    static final int SHUT_RDWR = 2;

    static final int TCP_NODELAY = 1;

    static final int MSG_PEEK = 0x02; /* Peek at incoming messages. */
    public static final int MSG_TRUNC = 0x20; /* The data was longer than the buffer. */
    public static final int MSG_DONTWAIT = 0x40; /* Nonblocking IO. */
    static final int MSG_EOR = 0x80; /* End of record. */
    public static final int MSG_NOSIGNAL = 0x4000; /* Do not generate SIGPIPE. */

    public static short IFF_UP = 0x1; /* interface is up		*/
    public static short IFF_BROADCAST = 0x2;		/* broadcast address valid	*/
    public static short IFF_LOOPBACK = 0x8;		/* is a loopback net		*/
    public static short IFF_RUNNING = 0x40; /* interface RFC2863 OPER_UP	*/
    public static short IFF_NOARP = 0x80; /* no ARP protocol		*/
    public static short IFF_MULTICAST = 0x1000;		/* Supports multicast		*/

    private final SocketOptions options;

    protected SocketIO(int domain, int type) {
        this(domain, type, 0);
    }

    protected SocketIO(int domain, int type, int protocol) {
        super(IOConstants.O_RDWR);
        this.options = new SocketOptions(domain, type, protocol);
    }

    /**
     * For a socket that a listening one accepts.
     */
    protected final void inheritOptions(SocketIO listener) {
        options.inherit(listener.options);
        linger = listener.linger;
        receiveTimeout = listener.receiveTimeout;
        sendTimeout = listener.sendTimeout;
    }

    protected List<NetworkIF> getNetworkIFs(Emulator<?> emulator) throws IOException {
        List<NetworkIF> list = ((AndroidSyscallHandler) emulator.getSyscallHandler()).getNetworkIFs();
        if (log.isDebugEnabled()) {
            log.debug("Return network ifs: {}", list);
        }
        if (emulator.getSyscallHandler().isVerbose()) {
            System.out.println(getClass().getSimpleName() + " return network ifs: " + list + " from " + emulator.getContext().getLRPointer());
        }
        return list;
    }

    @Override
    public int getsockopt(int level, int optname, Pointer optval, Pointer optlen) {
        byte[] value = level == SOL_SOCKET ? getSocketOption(optname, optlen.getInt(0)) : null;
        if (value == null) {
            value = options.get(level, optname);
        }
        if (value == null) {
            int errno = options.getLevelError(level, false);
            if (errno != 0) {
                return -errno;
            }
            log.warn("getsockopt fails with ENOPROTOOPT for an option that is not implemented: file={}, level={}, optname={}, optlen={}", this, level, optname, optlen.getInt(0));
            return -UnixEmulator.ENOPROTOOPT;
        }
        int size = Math.min(value.length, optlen.getInt(0));
        optval.write(0, value, 0, size);
        optlen.setInt(0, size);
        return 0;
    }

    /**
     * @param size what the guest has room for, by which a struct timeval of 64-bit code is known
     * @return null for one that is only a number
     */
    private byte[] getSocketOption(int optname, int size) {
        switch (optname) {
            case SO_ERROR:
                return SocketOptions.toBytes(takeError());
            case SO_ACCEPTCONN:
                return SocketOptions.toBytes(isListening() ? 1 : 0);
            case SO_LINGER:
                return linger.clone();
            case SO_PEERCRED:
                return SocketOptions.toBytes(peer);
            case SO_RCVTIMEO:
                return toTimeval(receiveTimeout, size);
            case SO_SNDTIMEO:
                return toTimeval(sendTimeout, size);
            default:
                return null;
        }
    }

    private static byte[] toTimeval(long millis, int size) {
        int seconds = (int) (millis / 1000), micros = (int) (millis % 1000 * 1000);
        return size < 16 ? SocketOptions.toBytes(seconds, micros) : SocketOptions.toBytes(seconds, 0, micros, 0);
    }

    protected boolean isListening() {
        return false;
    }

    /**
     * The process, user and group at the other end.
     */
    private int[] peer = {0, -1, -1};

    public final void setPeer(int pid, int uid, int gid) {
        peer = new int[]{pid, uid, gid};
    }

    private byte[] linger = new byte[8];

    /**
     * @return the errno of what went wrong since the last call, which gives it once, else 0
     */
    protected int takeError() {
        return 0;
    }

    @Override
    public final boolean isSocket() {
        return true;
    }

    /**
     * @return whether each write is a message of its own, of which a read that is too short loses the rest
     */
    public boolean hasMessages() {
        return false;
    }

    @Override
    public int setsockopt(int level, int optname, Pointer optval, int optlen) {
        try {
            if (level == SOL_SOCKET && (optname == SO_LINGER || optname == SO_RCVTIMEO || optname == SO_SNDTIMEO)) {
                return setStruct(optname, optval, optlen);
            }
            Integer result = options.set(level, optname, optval, optlen);
            if (result == null) {
                int errno = options.getLevelError(level, true);
                if (errno != 0) {
                    return -errno;
                }
                log.warn("setsockopt does nothing for an option that is not implemented: file={}, level={}, optname={}, optval={}", this, level, optname, Hex.encodeHexString(optval.getByteArray(0, optlen)));
                return 0;
            }
            if (result == 0 && level == SOL_SOCKET) {
                onSocketOption(optname, optval.getInt(0));
            } else if (result == 0 && level == IPPROTO_TCP && optname == TCP_NODELAY) {
                setTcpNoDelay(optval.getInt(0));
            }
            return result;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private void onSocketOption(int optname, int value) throws IOException {
        switch (optname) {
            case SO_REUSEADDR:
                setReuseAddress(value);
                break;
            case SO_BROADCAST:
                setBroadcast(value);
                break;
            case SO_SNDBUF:
                setSendBufferSize(value);
                break;
            case SO_RCVBUF:
                setReceiveBufferSize(value);
                break;
            case SO_KEEPALIVE:
                setKeepAlive(value);
                break;
        }
    }

    private int setStruct(int optname, Pointer optval, int optlen) throws IOException {
        if (optlen < 8) {
            return -UnixEmulator.EINVAL;
        }
        if (optname == SO_LINGER) {
            linger = optval.getByteArray(0, 8);
            setLinger(optval.getInt(0) == 0 ? -1 : optval.getInt(4));
            return 0;
        }
        long millis = getMillis(optval, optlen);
        if (millis < 0) {
            return -UnixEmulator.EDOM;
        }
        if (optname == SO_RCVTIMEO) {
            receiveTimeout = millis;
        } else {
            sendTimeout = millis;
        }
        return 0;
    }

    private long receiveTimeout;

    @Override
    public long getReceiveTimeout() {
        return receiveTimeout;
    }

    private long sendTimeout;

    /**
     * @return how many milliseconds a send may wait, SO_SNDTIMEO, 0 for no limit.
     */
    public long getSendTimeout() {
        return sendTimeout;
    }

    /**
     * @param optlen the size of the struct timeval, which has two numbers of the size of a pointer
     * @return -1 for one that cannot be
     */
    private static long getMillis(Pointer timeval, int optlen) {
        boolean is64Bit = optlen >= 16;
        long seconds = is64Bit ? timeval.getLong(0) : timeval.getInt(0);
        long micros = is64Bit ? timeval.getLong(8) : timeval.getInt(4);
        if (micros < 0 || micros >= 1000000) {
            return -1;
        }
        return TimeUnit.SECONDS.toMillis(seconds) + (micros + 999) / 1000; // 0 is no limit
    }

    /**
     * Only means something for datagrams.
     */
    protected void setBroadcast(int broadcast) throws IOException {
    }

    /**
     * Only means something for a connection.
     *
     * @param seconds how long close waits for what is not sent yet, 0 to reset the connection, -1 for the default
     */
    protected void setLinger(int seconds) throws IOException {
    }

    /**
     * These only mean something for a socket of the host.
     */
    protected void setTcpNoDelay(int tcpNoDelay) throws IOException {
    }

    protected void setReuseAddress(int reuseAddress) throws IOException {
    }

    protected void setKeepAlive(int keepAlive) throws IOException {
    }

    protected void setSendBufferSize(int size) throws IOException {
    }

    protected void setReceiveBufferSize(int size) throws IOException {
    }

    @Override
    public int getsockname(Pointer addr, Pointer addrlen) {
        try {
            fillAddress(getLocalSocketAddress(), addr, addrlen);
            return 0;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    protected byte[] getIp(InetAddress address) {
        return address.getAddress();
    }

    /**
     * Reads the sockaddr_in or sockaddr_in6 of the guest.
     */
    protected static InetSocketAddress getAddress(Pointer addr, int family) throws IOException {
        int sa_family = addr.getShort(0);
        if (sa_family != family) {
            throw new AbstractMethodError("sa_family=" + sa_family);
        }
        int port = Short.reverseBytes(addr.getShort(2)) & 0xffff;
        byte[] ip = family == AF_INET ? addr.getByteArray(4, 4) : addr.getByteArray(8, 16);
        return new InetSocketAddress(InetAddress.getByAddress(ip), port);
    }

    /**
     * Writes a sockaddr_in or sockaddr_in6, as much of it as the guest has space for.
     */
    protected final void fillAddress(InetSocketAddress socketAddress, Pointer addr, Pointer addrlen) {
        byte[] ip = getIp(socketAddress.getAddress());
        boolean ipv4 = ip.length == 4;
        ByteBuffer buffer = ByteBuffer.allocate(ipv4 ? IPV4_ADDR_LEN : IPV6_ADDR_LEN);
        buffer.put((byte) (ipv4 ? AF_INET : AF_INET6)).put((byte) 0); // a little endian short
        buffer.putShort((short) socketAddress.getPort());
        buffer.position(ipv4 ? 4 : 8);
        buffer.put(ip);
        addr.write(0, buffer.array(), 0, Math.min(addrlen.getInt(0), buffer.capacity()));
        addrlen.setInt(0, buffer.capacity());
    }

    protected abstract InetSocketAddress getLocalSocketAddress() throws IOException;

    @Override
    public int connect(Pointer addr, int addrlen) {
        if (addrlen == IPV4_ADDR_LEN) {
            return connect_ipv4(addr, addrlen);
        } else if(addrlen == IPV6_ADDR_LEN) {
            return connect_ipv6(addr, addrlen);
        } else {
            throw new IllegalStateException("addrlen=" + addrlen);
        }
    }

    @Override
    public int bind(Pointer addr, int addrlen) {
        if (addrlen == IPV4_ADDR_LEN) {
            return bind_ipv4(addr, addrlen);
        } else if(addrlen == IPV6_ADDR_LEN) {
            return bind_ipv6(addr, addrlen);
        } else {
            throw new IllegalStateException("addrlen=" + addrlen);
        }
    }

    @Override
    public int listen(int backlog) {
        throw new AbstractMethodError(getClass().getName());
    }

    @Override
    public int getpeername(Pointer addr, Pointer addrlen) {
        throw new AbstractMethodError(getClass().getName());
    }

    @Override
    public int shutdown(int how) {
        throw new AbstractMethodError(getClass().getName() + ": how=" + how);
    }

    protected abstract int connect_ipv6(Pointer addr, int addrlen);

    protected abstract int connect_ipv4(Pointer addr, int addrlen);

    protected int bind_ipv6(Pointer addr, int addrlen) {
        throw new AbstractMethodError(getClass().getName());
    }

    protected int bind_ipv4(Pointer addr, int addrlen) {
        throw new AbstractMethodError(getClass().getName());
    }

    @Override
    public int recvfrom(Backend backend, Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        if (flags == 0x0 && src_addr == null && addrlen == null) {
            return read(backend, buf, len);
        }

        throw new AbstractMethodError(getClass().getName() + ": recvfrom buf=" + buf + ", len=" + len + ", flags=0x" + Integer.toHexString(flags) + ", src_addr=" + src_addr + ", addrlen=" + addrlen);
    }

    @Override
    public int sendto(byte[] data, int flags, Pointer dest_addr, int addrlen) {
        flags &= ~(MSG_NOSIGNAL | MSG_DONTWAIT);

        if (flags == 0x0 && dest_addr == null && addrlen == 0) {
            return write(data);
        }

        throw new AbstractMethodError(Inspector.inspectString(data, getClass().getName() + ": sendto flags=0x" + Integer.toHexString(flags) + ", dest_addr=" + dest_addr + ", addrlen=" + addrlen));
    }

    @Override
    public int fstat(Emulator<?> emulator, com.github.unidbg.file.linux.StatStructure stat) {
        stat.st_dev = 0;
        stat.st_mode = IO.S_IFSOCK | 0777;
        stat.st_nlink = 1;
        stat.st_uid = 0;
        stat.st_gid = 0;
        stat.st_size = 0;
        stat.st_blksize = 0x1000;
        stat.setSt_ino(inode);
        stat.pack();
        return 0;
    }

    private final long inode = BaseInode.nextAnonymous();

    @Override
    public String getPath() {
        return "socket:[" + inode + "]";
    }

    @Override
    public int getdents64(Pointer dirp, int size) {
        throw new UnsupportedOperationException();
    }
}
