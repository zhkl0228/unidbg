package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.linux.struct.IFConf;
import com.github.unidbg.linux.struct.IFReq;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.SocketAddresses;
import com.github.unidbg.unix.file.SocketErrors;
import com.github.unidbg.unix.struct.SockAddr;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.List;
import java.util.function.ToIntBiFunction;

/**
 * A socket of the internet, which also tells about the network interfaces.
 */
public abstract class InetSocketIO extends SocketIO {

    private static final Logger log = LoggerFactory.getLogger(InetSocketIO.class);

    private static final short ARPHRD_ETHER = 1;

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
        if (request == SIOCGIFCONF) {
            return getIFaceList(emulator, argp);
        }
        if (request == SIOCGIFFLAGS) {
            return getIFaceFlags(emulator, argp);
        }
        if (request == SIOCGIFADDR) {
            return getIFaceAddress(emulator, argp);
        }
        if (request == SIOCGIFBRDADDR) {
            return getIFaceBroadcast(emulator, argp);
        }
        if (request == SIOCGIFHWADDR) {
            return getIFaceHwAddress(emulator, argp);
        }
        if (request == SIOCGIFINDEX) {
            return getIFaceIndex(emulator, argp);
        }
        if (request == SIOCGIFNAME) {
            return getIFaceName(emulator, argp);
        }

        return super.ioctl(emulator, request, argp);
    }

    /**
     * Gives as many interfaces as the buffer has room for, or without a buffer the size that all of them need.
     */
    private int getIFaceList(Emulator<?> emulator, long argp) {
        try {
            IFConf conf = IFConf.create(emulator, UnidbgPointer.pointer(emulator, argp));
            Pointer buffer = UnidbgPointer.pointer(emulator, conf.getIfcuReq());
            int size = IFReq.sizeOf(emulator);
            int total = 0;
            for (NetworkIF networkIF : getNetworkIFs(emulator)) {
                if (buffer != null) {
                    if (conf.ifc_len - total < size) {
                        break;
                    }
                    IFReq ifReq = IFReq.createIFReq(emulator, buffer.share(total));
                    ifReq.setName(networkIF.ifName);
                    ifReq.pack();
                    setAddress(ifReq, networkIF.ipv4);
                }
                total += size;
            }
            conf.ifc_len = total;
            conf.pack();
            return 0;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static int setAddress(IFReq req, Inet4Address address) {
        SockAddr sockAddr = new SockAddr(req.getAddrPointer());
        sockAddr.sin_family = AF_INET;
        sockAddr.sin_port = 0;
        sockAddr.sin_addr = Arrays.copyOf(address.getAddress(), IPV4_ADDR_LEN - 4);
        sockAddr.pack();
        return 0;
    }

    /**
     * Makes the call for the interface with the name in the request.
     */
    private int callIFace(Emulator<?> emulator, long argp, ToIntBiFunction<IFReq, NetworkIF> call) {
        IFReq req = IFReq.createIFReq(emulator, UnidbgPointer.pointer(emulator, argp));
        String ifName = req.getPointer().getString(0);
        try {
            List<NetworkIF> list = getNetworkIFs(emulator);
            for (NetworkIF networkIF : list) {
                if (ifName.equals(networkIF.ifName)) {
                    return call.applyAsInt(req, networkIF);
                }
            }
            log.warn("No network interface {} among {}, the call fails with ENODEV. Override AndroidSyscallHandler.getNetworkIFs to give others", ifName, list);
            return -UnixEmulator.ENODEV;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    protected int getIFaceAddress(Emulator<?> emulator, long argp) {
        return callIFace(emulator, argp, (req, networkIF) -> setAddress(req, networkIF.ipv4));
    }

    protected int getIFaceBroadcast(Emulator<?> emulator, long argp) {
        return callIFace(emulator, argp, (req, networkIF) -> {
            if (networkIF.broadcast != null) {
                return setAddress(req, networkIF.broadcast);
            }
            req.getAddrPointer().setMemory(0, IPV4_ADDR_LEN, (byte) 0); // 0.0.0.0, as for lo
            req.getAddrPointer().setShort(0, AF_INET);
            return 0;
        });
    }

    protected int getIFaceHwAddress(Emulator<?> emulator, long argp) {
        return callIFace(emulator, argp, (req, networkIF) -> {
            if (networkIF.hwAddr == null) {
                log.warn("The hardware address of {} is refused with EACCES, which is what Android does with an app. To answer the call give NetworkIF one, see AndroidSyscallHandler.getNetworkIFs", networkIF);
                return -UnixEmulator.EACCES;
            }
            req.getAddrPointer().setMemory(0, IPV4_ADDR_LEN, (byte) 0);
            req.getAddrPointer().setShort(0, ARPHRD_ETHER);
            req.getAddrPointer().write(2, networkIF.hwAddr, 0, networkIF.hwAddr.length);
            return 0;
        });
    }

    protected int getIFaceIndex(Emulator<?> emulator, long argp) {
        return callIFace(emulator, argp, (req, networkIF) -> {
            req.getAddrPointer().setInt(0, networkIF.index);
            return 0;
        });
    }

    protected int getIFaceFlags(Emulator<?> emulator, long argp) {
        return callIFace(emulator, argp, (req, networkIF) -> {
            int flags = IFF_UP | IFF_RUNNING;
            if (networkIF.isLoopback()) {
                flags |= IFF_LOOPBACK;
            } else if(networkIF.broadcast != null) {
                flags |= IFF_BROADCAST;
                flags |= IFF_MULTICAST;
            }
            req.getAddrPointer().setShort(0, (short) flags);
            return 0;
        });
    }

    protected int getIFaceName(Emulator<?> emulator, long argp) {
        IFReq req = IFReq.createIFReq(emulator, UnidbgPointer.pointer(emulator, argp));
        Pointer ptr = req.getAddrPointer();
        int ifindex = ptr.getInt(0);
        if (log.isDebugEnabled()) {
            log.debug("get iface name: {}", ifindex);
        }
        try {
            List<NetworkIF> list = getNetworkIFs(emulator);
            for (NetworkIF networkIF : list) {
                if (ifindex == networkIF.index) {
                    req.setName(networkIF.ifName);
                    req.pack();
                    return 0;
                }
            }
            log.warn("No network interface with index {} among {}, the call fails with ENODEV. Override AndroidSyscallHandler.getNetworkIFs to give others", ifindex, list);
            return -UnixEmulator.ENODEV;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }
}
