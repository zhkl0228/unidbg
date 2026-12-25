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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketException;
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

    private static final int IPPROTO_IP = 0;
    public static final int IPPROTO_ICMP = 1;
    public static final int IPPROTO_TCP = 6;
    public static final int IPPROTO_UDP = 17;

    protected static final int SOL_SOCKET = 1;

    private static final int SO_REUSEADDR = 2;
    private static final int SO_ERROR = 4;
    private static final int SO_BROADCAST = 6;
    private static final int SO_SNDBUF = 7;
    private static final int SO_RCVBUF = 8;
    private static final int SO_KEEPALIVE = 9;
    private static final int SO_LINGER = 13;
    private static final int SO_RCVTIMEO = 20;
    private static final int SO_SNDTIMEO = 21;
    protected static final int SO_PEERSEC = 31;

    static final int SHUT_RD = 0;
    static final int SHUT_WR = 1;
    static final int SHUT_RDWR = 2;

    private static final int TCP_NODELAY = 1;
    private static final int TCP_MAXSEG = 2;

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

    protected SocketIO() {
        super(IOConstants.O_RDWR);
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
    public long lseek(long offset, int whence) {
        return -UnixEmulator.ESPIPE;
    }

    @Override
    public int getsockopt(int level, int optname, Pointer optval, Pointer optlen) {
        try {
            switch (level) {
                case SOL_SOCKET:
                    if (optname == SO_ERROR) {
                        optlen.setInt(0, 4);
                        optval.setInt(0, takeError());
                        return 0;
                    }
                    break;
                case IPPROTO_TCP:
                    if (optname == TCP_NODELAY) {
                        optlen.setInt(0, 4);
                        optval.setInt(0, getTcpNoDelay());
                        return 0;
                    }
                    break;
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        throw new AbstractMethodError(getClass().getName() + ": getsockopt level=" + level + ", optname=" + optname + ", optval=" + optval + ", optlen=" + optlen);
    }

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

    protected abstract int getTcpNoDelay() throws SocketException;

    @Override
    public int setsockopt(int level, int optname, Pointer optval, int optlen) {
        try {
            switch (level) {
                case SOL_SOCKET:
                    switch (optname) {
                        case SO_REUSEADDR:
                            if (optlen != 4) {
                                throw new IllegalStateException("optlen=" + optlen);
                            }
                            setReuseAddress(optval.getInt(0));
                            return 0;
                        case SO_BROADCAST:
                            if (optlen != 4) {
                                throw new IllegalStateException("optlen=" + optlen);
                            }
                            setBroadcast(optval.getInt(0));
                            return 0;
                        case SO_SNDBUF:
                            if (optlen != 4) {
                                throw new IllegalStateException("optlen=" + optlen);
                            }
                            setSendBufferSize(optval.getInt(0));
                            return 0;
                        case SO_RCVBUF:
                            if (optlen != 4) {
                                throw new IllegalStateException("optlen=" + optlen);
                            }
                            setReceiveBufferSize(optval.getInt(0));
                            return 0;
                        case SO_KEEPALIVE:
                            if (optlen != 4) {
                                throw new IllegalStateException("optlen=" + optlen);
                            }
                            setKeepAlive(optval.getInt(0));
                            return 0;
                        case SO_LINGER:
                            if (optlen != 8) {
                                throw new IllegalStateException("optlen=" + optlen);
                            }
                            setLinger(optval.getInt(0) == 0 ? -1 : optval.getInt(4));
                            return 0;
                        case SO_RCVTIMEO:
                            receiveTimeout = getMillis(optval, optlen);
                            return 0;
                        case SO_SNDTIMEO:
                            sendTimeout = getMillis(optval, optlen);
                            return 0;
                    }
                    break;
                case IPPROTO_TCP:
                    switch (optname) {
                        case TCP_NODELAY:
                            if (optlen != 4) {
                                throw new IllegalStateException("optlen=" + optlen);
                            }
                            setTcpNoDelay(optval.getInt(0));
                            return 0;
                        case TCP_MAXSEG:
                            if (optlen != 4) {
                                throw new IllegalStateException("optlen=" + optlen);
                            }
                            log.debug("setsockopt TCP_MAXSEG={}", optval.getInt(0));
                            return 0;
                    }
                    break;
                case IPPROTO_IP:
                    return 0;
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }

        log.warn("setsockopt level={}, optname={}, optval={}, optlen={}", level, optname, optval, optlen);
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
     */
    private static long getMillis(Pointer timeval, int optlen) {
        boolean is64Bit = optlen == 16;
        long seconds = is64Bit ? timeval.getLong(0) : timeval.getInt(0);
        long micros = is64Bit ? timeval.getLong(8) : timeval.getInt(4);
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

    protected abstract void setTcpNoDelay(int tcpNoDelay) throws IOException;

    protected abstract void setReuseAddress(int reuseAddress) throws IOException;

    protected abstract void setKeepAlive(int keepAlive) throws IOException;

    protected abstract void setSendBufferSize(int size) throws IOException;

    protected abstract void setReceiveBufferSize(int size) throws IOException;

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
