package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.DataQueue;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.Inet4Address;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;

/**
 * A socket of NETLINK_ROUTE, over which the kernel tells about the network interfaces and their addresses.
 */
public class NetLinkSocket extends SocketIO {

    private static final Logger log = LoggerFactory.getLogger(NetLinkSocket.class);

    private static final int NLMSG_ERROR = 2;
    private static final int NLMSG_DONE = 3;
    private static final int FIRST_TYPE = 0x10; // those before are for netlink itself

    private static final int RTM_NEWLINK = 0x10;
    private static final int RTM_GETLINK = 0x12;
    private static final int RTM_NEWADDR = 0x14;
    private static final int RTM_GETADDR = 0x16;
    private static final int LAST_TYPE = 0x7f; // there are fewer, which differs by the version
    private static final int KIND_GET = 2; // of the four that each object has

    private static final int NLM_F_REQUEST = 0x1;
    private static final int NLM_F_MULTI = 0x2;
    private static final int NLM_F_ACK = 0x4;
    private static final int NLM_F_DUMP = 0x300; // NLM_F_ROOT and NLM_F_MATCH, either of which is enough

    private static final int ADDRESS_SIZE = 12; // of a struct sockaddr_nl: the family, the port and the groups

    private static final int ANDROID_11 = 30;
    private static final int FIRST_APPLICATION_UID = 10000;

    private final Emulator<?> emulator;
    private final DataQueue incoming = new DataQueue();
    private int port; // 0 until it has one
    private int groups;

    /**
     * @param type SOCK_RAW or SOCK_DGRAM, which are the same
     */
    public NetLinkSocket(Emulator<?> emulator, int type) {
        super(AF_NETLINK, type);
        this.emulator = emulator;
    }

    private AndroidSyscallHandler getSyscallHandler() {
        return (AndroidSyscallHandler) emulator.getSyscallHandler();
    }

    @Override
    public boolean hasMessages() {
        return true;
    }

    @Override
    public void close() {
        incoming.clear();
        getSyscallHandler().getSocketNames().removePort(port);
    }

    // Addresses

    private void bindToAny() {
        if (port == 0) {
            port = getSyscallHandler().getSocketNames().addAnyPort(emulator.getPid());
        }
    }

    /**
     * @return whether the policy of the system keeps an app from learning about the links, which it does since Android 11
     */
    private boolean isRestricted() {
        AndroidSyscallHandler handler = getSyscallHandler();
        return handler.getSdk() >= ANDROID_11 && handler.getCredentials().getUid() >= FIRST_APPLICATION_UID;
    }

    @Override
    public int bind(Pointer addr, int addrlen) {
        if (isRestricted()) {
            return -UnixEmulator.EACCES;
        }
        if (addrlen < ADDRESS_SIZE || addr.getShort(0) != AF_NETLINK) {
            return -UnixEmulator.EINVAL;
        }
        int wanted = addr.getInt(4);
        if (port != 0 && wanted != port) {
            return -UnixEmulator.EINVAL;
        }
        if (port == 0 && wanted != 0) {
            if (!getSyscallHandler().getSocketNames().addPort(wanted)) {
                return -UnixEmulator.EADDRINUSE;
            }
            port = wanted;
        }
        bindToAny();
        groups = addr.getInt(8);
        if (groups != 0) {
            log.info("Nothing ever changes about the network, so no message comes for the groups 0x{}: LR={}", Integer.toHexString(groups), emulator.getContext().getLRPointer());
        }
        return 0;
    }

    @Override
    public int connect(Pointer addr, int addrlen) {
        bindToAny();
        return 0;
    }

    private static void writeAddress(int port, int groups, Pointer addr, Pointer addrlen) {
        byte[] address = SocketOptions.toBytes(AF_NETLINK, port, groups);
        addr.write(0, address, 0, Math.min(addrlen.getInt(0), ADDRESS_SIZE));
        addrlen.setInt(0, ADDRESS_SIZE);
    }

    @Override
    public int getsockname(Pointer addr, Pointer addrlen) {
        writeAddress(port, groups, addr, addrlen);
        return 0;
    }

    /**
     * The kernel is at the other end.
     */
    @Override
    public int getpeername(Pointer addr, Pointer addrlen) {
        writeAddress(0, 0, addr, addrlen);
        return 0;
    }

    @Override
    public int listen(int backlog) {
        return -UnixEmulator.EOPNOTSUPP;
    }

    @Override
    public int shutdown(int how) {
        return -UnixEmulator.EOPNOTSUPP;
    }

    // Requests

    @Override
    public int write(byte[] data) {
        return sendto(data, 0, null, 0);
    }

    @Override
    public int sendto(byte[] data, int flags, Pointer dest_addr, int addrlen) {
        if ((flags & MSG_OOB) != 0) {
            return -UnixEmulator.EOPNOTSUPP;
        }
        bindToAny();
        ByteBuffer requests = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        for (int position = 0; position + RouteMessage.HEADER_SIZE <= data.length; ) {
            int size = requests.getInt(position);
            if (size < RouteMessage.HEADER_SIZE || size > data.length - position) {
                break;
            }
            byte[] request = new byte[size];
            System.arraycopy(data, position, request, 0, size);
            int type = requests.getShort(position + 4) & 0xffff;
            if (type == RTM_GETLINK && isRestricted()) {
                return -UnixEmulator.EACCES;
            }
            handle(request, type, requests.getShort(position + 6), requests.getInt(position + 8));
            position += RouteMessage.align(size);
        }
        return data.length;
    }

    private void handle(byte[] request, int type, int flags, int sequence) {
        int error = 0;
        if ((flags & NLM_F_REQUEST) != 0 && type >= FIRST_TYPE) {
            try {
                if ((flags & NLM_F_DUMP) != 0 && (type == RTM_GETLINK || type == RTM_GETADDR)) {
                    dump(request, type, sequence);
                    return;
                }
                error = type == RTM_GETLINK ? giveLink(request, sequence) : refuse(request, type);
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }
        if (error != 0 || (flags & NLM_F_ACK) != 0) {
            addResult(request, sequence, error);
        }
    }

    private static final int NLM_F_CAPPED = 0x100;
    private static final int ANDROID_16 = 36;

    /**
     * Has the request behind it, of which only the header for one that succeeds.
     */
    private void addResult(byte[] request, int sequence, int error) {
        boolean capped = error == 0;
        int flags = capped && getSyscallHandler().getSdk() >= ANDROID_16 ? NLM_F_CAPPED : 0; // since Linux 4.12
        byte[] data = capped ? Arrays.copyOf(request, RouteMessage.HEADER_SIZE) : request;
        add(new RouteMessage(NLMSG_ERROR, flags, sequence, port, data.length).putInts(error).putAll(data).toBytes());
    }

    private int refuse(byte[] request, int type) {
        int errno = type <= LAST_TYPE && (type - FIRST_TYPE) % 4 != KIND_GET ? UnixEmulator.EPERM : UnixEmulator.EOPNOTSUPP;
        log.warn("The request of the type 0x{} is not implemented and fails with errno {}: LR={}\n{}", Integer.toHexString(type), errno, emulator.getContext().getLRPointer(),
                Inspector.inspectString(request, "netlink"));
        return -errno;
    }

    private void add(byte[] message) {
        incoming.add(message, 0, message.length);
    }

    private static final int DUMP_SIZE = 3776; // NLMSG_GOODSIZE

    /**
     * As many as fit are received together, and the end alone.
     */
    private void dump(byte[] request, int type, int sequence) throws IOException {
        ByteArrayOutputStream messages = new ByteArrayOutputStream();
        int family = request.length > RouteMessage.HEADER_SIZE ? request[RouteMessage.HEADER_SIZE] : AF_UNSPEC;
        for (NetworkIF networkIF : getNetworkIFs(emulator)) {
            if (type == RTM_GETADDR && family != AF_UNSPEC && family != AF_INET) {
                continue;
            }
            byte[] message = type == RTM_GETLINK ? createLink(networkIF, NLM_F_MULTI, sequence) : createAddress(networkIF, sequence);
            if (messages.size() + message.length > DUMP_SIZE) {
                add(messages.toByteArray());
                messages.reset();
            }
            messages.write(message);
        }
        if (messages.size() > 0) {
            add(messages.toByteArray());
        }
        add(new RouteMessage(NLMSG_DONE, NLM_F_MULTI, sequence, port).putInts(0).toBytes());
    }

    private static final int ARPHRD_ETHER = 1, ARPHRD_LOOPBACK = 772;
    private static final int IFF_LOWER_UP = 0x10000;
    private static final int IF_OPER_UNKNOWN = 0, IF_OPER_UP = 6;
    private static final int STATISTICS_SIZE = 96; // of a struct rtnl_link_stats

    private static final int IFLA_ADDRESS = 1, IFLA_BROADCAST = 2, IFLA_IFNAME = 3, IFLA_MTU = 4, IFLA_STATS = 7, IFLA_TXQLEN = 13, IFLA_OPERSTATE = 16, IFLA_LINKMODE = 17;

    private static final byte[] ETHERNET_BROADCAST = {-1, -1, -1, -1, -1, -1};

    /**
     * One other than that for the loopback has no address when {@link NetworkIF#hwAddr} is null.
     */
    private byte[] createLink(NetworkIF networkIF, int flags, int sequence) {
        boolean loopback = networkIF.isLoopback();
        byte[] address = loopback ? new byte[ETHERNET_BROADCAST.length] : networkIF.hwAddr;
        return new RouteMessage(RTM_NEWLINK, flags, sequence, port)
                .putShort(AF_UNSPEC).putShort(loopback ? ARPHRD_LOOPBACK : ARPHRD_ETHER).putInts(networkIF.index, networkIF.getFlags() | IFF_LOWER_UP, 0)
                .putAttribute(IFLA_IFNAME, networkIF.ifName)
                .putAttribute(IFLA_TXQLEN, NetworkIF.QUEUE_LENGTH)
                .putAttribute(IFLA_OPERSTATE, new byte[]{(byte) (loopback ? IF_OPER_UNKNOWN : IF_OPER_UP)})
                .putAttribute(IFLA_LINKMODE, new byte[1])
                .putAttribute(IFLA_MTU, networkIF.getMtu())
                .putOptional(IFLA_ADDRESS, address)
                .putOptional(IFLA_BROADCAST, loopback || address == null ? address : ETHERNET_BROADCAST)
                .putAttribute(IFLA_STATS, new byte[STATISTICS_SIZE]).toBytes();
    }

    private int giveLink(byte[] request, int sequence) throws IOException {
        int index = ByteBuffer.wrap(request).order(ByteOrder.LITTLE_ENDIAN).getInt(RouteMessage.HEADER_SIZE + 4); // of a struct ifinfomsg
        String name = index == 0 ? findName(request) : null;
        if (index == 0 && name == null) {
            return -UnixEmulator.EINVAL;
        }
        List<NetworkIF> list = getNetworkIFs(emulator);
        for (NetworkIF networkIF : list) {
            if (name == null ? networkIF.index == index : networkIF.ifName.equals(name)) {
                add(createLink(networkIF, 0, sequence));
                return 0;
            }
        }
        warnMissing(name == null ? "with index " + index : name, list);
        return -UnixEmulator.ENODEV;
    }

    private static final int LINK_SIZE = 16; // of a struct ifinfomsg

    /**
     * @return the name of the interface in the attributes of the request, null without one
     */
    private static String findName(byte[] request) {
        ByteBuffer buffer = ByteBuffer.wrap(request).order(ByteOrder.LITTLE_ENDIAN);
        for (int position = RouteMessage.HEADER_SIZE + LINK_SIZE; position + RouteMessage.ATTRIBUTE_HEADER_SIZE <= request.length; ) {
            int size = buffer.getShort(position) & 0xffff;
            if (size < RouteMessage.ATTRIBUTE_HEADER_SIZE || size > request.length - position) {
                break;
            }
            if (buffer.getShort(position + 2) == IFLA_IFNAME) {
                String name = new String(request, position + RouteMessage.ATTRIBUTE_HEADER_SIZE, size - RouteMessage.ATTRIBUTE_HEADER_SIZE, StandardCharsets.UTF_8);
                int end = name.indexOf('\0');
                return end == -1 ? name : name.substring(0, end);
            }
            position += RouteMessage.align(size);
        }
        return null;
    }

    private static final int IFA_F_PERMANENT = 0x80;
    private static final int RT_SCOPE_UNIVERSE = 0, RT_SCOPE_HOST = 254;
    private static final int FOREVER = -1;
    private static final int CREATED = 1000; // in hundredths of a second since the system started

    private static final int IFA_ADDRESS = 1, IFA_LOCAL = 2, IFA_LABEL = 3, IFA_BROADCAST = 4, IFA_CACHEINFO = 6, IFA_FLAGS = 8;

    private byte[] createAddress(NetworkIF networkIF, int sequence) {
        Inet4Address broadcast = networkIF.broadcast;
        return new RouteMessage(RTM_NEWADDR, NLM_F_MULTI, sequence, port)
                .putBytes(AF_INET, networkIF.prefixLength, IFA_F_PERMANENT, networkIF.isLoopback() ? RT_SCOPE_HOST : RT_SCOPE_UNIVERSE).putInts(networkIF.index)
                .putAttribute(IFA_ADDRESS, networkIF.ipv4.getAddress())
                .putAttribute(IFA_LOCAL, networkIF.ipv4.getAddress())
                .putOptional(IFA_BROADCAST, broadcast == null ? null : broadcast.getAddress())
                .putAttribute(IFA_LABEL, networkIF.ifName)
                .putAttribute(IFA_FLAGS, IFA_F_PERMANENT)
                .putAttribute(IFA_CACHEINFO, SocketOptions.toBytes(FOREVER, FOREVER, CREATED, CREATED)).toBytes();
    }

    // Answers

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        return recvfrom(backend, buffer, count, 0, null, null);
    }

    @Override
    public int checkReceive(int flags) {
        return (flags & MSG_OOB) == 0 ? super.checkReceive(flags) : -UnixEmulator.EOPNOTSUPP;
    }

    @Override
    public int recvfrom(Backend backend, Pointer buf, int len, int flags, Pointer src_addr, Pointer addrlen) {
        if (!canRead()) {
            throw new IllegalStateException("Nothing comes over " + this + " without a request");
        }
        int size = incoming.getFirstSize();
        byte[] data = incoming.read(Math.min(len, size), true);
        if ((flags & MSG_PEEK) == 0) {
            incoming.removeFirst();
        }
        buf.write(0, data, 0, data.length);
        if (src_addr != null) {
            writeAddress(0, 0, src_addr, addrlen);
        }
        return (flags & MSG_TRUNC) != 0 ? size : data.length;
    }

    @Override
    public boolean canRead() {
        return incoming.count() > 0;
    }

    @Override
    protected int available() {
        return Math.max(incoming.getFirstSize(), 0);
    }

    @Override
    public long getTotalInput() {
        return incoming.getTotalWritten();
    }

    @Override
    public String toString() {
        return getPath();
    }

}
