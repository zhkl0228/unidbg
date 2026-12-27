package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.SocketAddresses;
import com.github.unidbg.unix.file.SocketErrors;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;

/**
 * A socket of the internet, which also tells about the network interfaces.
 */
public abstract class InetSocketIO extends SocketIO {

    private static final Logger log = LoggerFactory.getLogger(InetSocketIO.class);

    private final short family;

    protected InetSocketIO(short family, int type, int protocol) {
        super(family, type, protocol);
        this.family = family;
    }

    protected abstract int bind(InetSocketAddress address) throws IOException;

    protected abstract int connect(InetSocketAddress address) throws IOException;

    /**
     * @return null when the socket is not connected.
     */
    protected abstract InetSocketAddress getRemoteSocketAddress() throws IOException;

    @Override
    protected int bind_ipv4(Pointer addr, int addrlen) {
        return bindTo(addr, AF_INET);
    }

    @Override
    protected int bind_ipv6(Pointer addr, int addrlen) {
        return bindTo(addr, AF_INET6);
    }

    private int bindTo(Pointer addr, short family) {
        try {
            InetSocketAddress address = getAddress(addr, family);
            log.debug("bind address={}", address);
            return bind(address);
        } catch (IOException e) {
            return -SocketErrors.getErrno(e);
        }
    }

    @Override
    protected int connect_ipv4(Pointer addr, int addrlen) {
        return connectTo(addr, AF_INET);
    }

    @Override
    protected int connect_ipv6(Pointer addr, int addrlen) {
        return connectTo(addr, AF_INET6);
    }

    private int connectTo(Pointer addr, short family) {
        try {
            InetSocketAddress address = getAddress(addr, family);
            log.debug("connect address={}", address);
            return connect(address);
        } catch (IOException e) {
            return -SocketErrors.getErrno(e);
        }
    }

    @Override
    public int getpeername(Pointer addr, Pointer addrlen) {
        try {
            InetSocketAddress remote = getRemoteSocketAddress();
            if (remote == null) {
                return -UnixEmulator.ENOTCONN;
            }
            fillAddress(remote, addr, addrlen);
            return 0;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    protected byte[] getIp(InetAddress address) {
        return SocketAddresses.getIp(address, family == AF_INET6);
    }

    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        if (request == SIOCGIFADDR) {
            return getIFaceAddress(emulator, argp);
        }
        if (request == SIOCGIFBRDADDR) {
            return getIFaceBroadcast(emulator, argp);
        }
        if (request == SIOCGIFNETMASK) {
            return callIFace(emulator, argp, (req, networkIF) -> setAddress(req, networkIF.getNetmask()));
        }
        return super.ioctl(emulator, request, argp);
    }

    protected int getIFaceAddress(Emulator<?> emulator, long argp) {
        return callIFace(emulator, argp, (req, networkIF) -> setAddress(req, networkIF.ipv4.getAddress()));
    }

    protected int getIFaceBroadcast(Emulator<?> emulator, long argp) {
        return callIFace(emulator, argp, (req, networkIF) -> setAddress(req, networkIF.broadcast == null ? new byte[4] : networkIF.broadcast.getAddress())); // 0.0.0.0 for lo
    }

}
