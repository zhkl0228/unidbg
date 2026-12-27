package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.ios.DarwinInterface;
import com.github.unidbg.ios.DarwinSyscall;
import com.github.unidbg.ios.DarwinSyscallHandler;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.SocketAddresses;
import com.github.unidbg.unix.file.SocketErrors;
import com.github.unidbg.unix.file.UdpChannel;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.List;
import java.util.Objects;

/**
 * A socket of the internet.
 */
public abstract class InetSocketIO extends SocketIO {

    private static final Logger log = LoggerFactory.getLogger(InetSocketIO.class);

    private static final int IPV4_ADDR_LEN = 16; // struct sockaddr_in
    private static final int IPV6_ADDR_LEN = 28; // struct sockaddr_in6

    final Emulator<?> emulator;
    protected final short family;
    private final InternetOptions internetOptions;

    /**
     * @param channel null for a stream
     */
    InetSocketIO(Emulator<?> emulator, short family, UdpChannel channel, int sendBufferSize, int receiveBufferSize) {
        super(sendBufferSize, receiveBufferSize);
        this.emulator = emulator;
        this.family = family;
        this.internetOptions = new InternetOptions(family == AF_INET6, channel, () -> getNetworkInterfaces(emulator));
        setDefunctOk();
    }

    @Override
    Integer setInternetOption(int level, int optname, Pointer optval, int optlen) throws IOException {
        if (!InternetOptions.isLevel(level)) {
            return null;
        }
        int result = checkInternetOption(level, optname);
        return result == 0 ? internetOptions.set(optname, optval, optlen) : result;
    }

    @Override
    int checkInternetOption(int level, int optname) {
        return internetOptions.check(level, optname);
    }

    @Override
    ByteBuffer getInternetOption(int optname) {
        return internetOptions.get(optname);
    }

    protected interface AddressCall {
        /**
         * @return 0 or more, or a negative errno
         */
        int call(InetSocketAddress address) throws IOException;
    }

    /**
     * Makes the call with an address of the guest, unless that is none for this socket.
     */
    protected final int callWithAddress(Pointer addr, int addrlen, AddressCall call) {
        short sa_family = getFamily(addr);
        if (sa_family == AF_UNSPEC) {
            throw new AbstractMethodError(this + ": sa_family=" + sa_family + ", addrlen=" + addrlen);
        }
        if (sa_family != family) {
            return -UnixEmulator.EAFNOSUPPORT;
        }
        if (addrlen != (family == AF_INET ? IPV4_ADDR_LEN : IPV6_ADDR_LEN)) {
            return -UnixEmulator.EINVAL;
        }
        try {
            int port = Short.reverseBytes(addr.getShort(2)) & 0xffff;
            byte[] ip = family == AF_INET ? addr.getByteArray(4, 4) : addr.getByteArray(8, 16);
            return call.call(new InetSocketAddress(InetAddress.getByAddress(ip), port));
        } catch (IOException e) {
            return -SocketErrors.getErrno(e);
        }
    }

    protected final void writeAddress(InetSocketAddress address, Pointer addr, Pointer addrlen) {
        writeAddress(toSockaddr(address), addr, addrlen);
    }

    protected final byte[] toSockaddr(InetSocketAddress address) {
        boolean ipv4 = family == AF_INET;
        ByteBuffer buffer = ByteBuffer.allocate(ipv4 ? IPV4_ADDR_LEN : IPV6_ADDR_LEN);
        buffer.put((byte) buffer.capacity()).put((byte) family);
        buffer.putShort((short) address.getPort());
        buffer.position(ipv4 ? 4 : 8);
        buffer.put(SocketAddresses.getIp(address.getAddress(), !ipv4));
        return buffer.array();
    }

    private static final int SIOCGIFFLAGS = 0xc0206911;

    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        if ((int) request == SIOCGIFFLAGS) {
            UnidbgPointer ifreq = Objects.requireNonNull(UnidbgPointer.pointer(emulator, argp));
            String name = ifreq.getString(0);
            for (DarwinInterface networkInterface : getNetworkInterfaces(emulator)) {
                if (networkInterface.getName().equals(name)) {
                    ifreq.setShort(16, (short) networkInterface.getFlags());
                    return 0;
                }
            }
            return -DarwinSyscall.ENXIO;
        }
        return super.ioctl(emulator, request, argp);
    }

    protected static List<DarwinInterface> getNetworkInterfaces(Emulator<?> emulator) {
        try {
            return ((DarwinSyscallHandler) emulator.getSyscallHandler()).getNetworkInterfaces();
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    protected abstract int bind(InetSocketAddress address) throws IOException;

    protected abstract int connect(InetSocketAddress address) throws IOException;

    protected abstract InetSocketAddress getLocalSocketAddress() throws IOException;

    /**
     * @return null when the socket is not connected
     */
    protected abstract InetSocketAddress getRemoteSocketAddress() throws IOException;

    @Override
    public int bind(Pointer addr, int addrlen) {
        return callWithAddress(addr, addrlen, address -> {
            log.debug("bind address={}", address);
            return bind(address);
        });
    }

    @Override
    public int connect(Pointer addr, int addrlen) {
        return callWithAddress(addr, addrlen, address -> {
            log.debug("connect address={}", address);
            return connect(address);
        });
    }

    @Override
    public int getsockname(Pointer addr, Pointer addrlen) {
        try {
            writeAddress(getLocalSocketAddress(), addr, addrlen);
            return 0;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public int getpeername(Pointer addr, Pointer addrlen) {
        try {
            InetSocketAddress remote = getRemoteSocketAddress();
            if (remote == null) {
                return -UnixEmulator.ENOTCONN;
            }
            writeAddress(remote, addr, addrlen);
            return 0;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

}
