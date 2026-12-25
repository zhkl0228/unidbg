package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.DataQueue;
import com.github.unidbg.unix.file.TcpChannel;
import com.github.unidbg.unix.file.UdpChannel;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.math.BigInteger;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Objects;

/**
 * A socket for AF_SYSTEM that is connected to a control of the kernel, as its kern_control.c has them. There is one here:
 * com.apple.netsrc, which getaddrinfo asks to put the addresses in front that can be reached, see netsrc.c.
 */
public final class ControlSocket extends SocketIO {

    private static final Logger log = LoggerFactory.getLogger(ControlSocket.class);

    public static final int SYSPROTO_CONTROL = 2;

    private static final int SEND_SIZE = 2048;
    private static final int RECEIVE_SIZE = 8192;

    private static final int CTLIOCGINFO = 0xc0644e03;
    private static final int ADDRESS_SIZE = 32; // struct sockaddr_ctl
    private static final short AF_SYS_CONTROL = 2;

    private static final String NETSRC_CTLNAME = "com.apple.netsrc";
    private static final int NETSRC_ID = 7;
    private static final int NETSRC_CURVERS = 1;
    private static final int REQUEST_SIZE = 36; // struct netsrc_req
    private static final int REPLY_SIZE = 40; // struct netsrc_rep

    private final DataQueue incoming = new DataQueue();
    private boolean connected;
    private boolean inputEnded;
    private long totalReceived;

    public ControlSocket() {
        super(SEND_SIZE, RECEIVE_SIZE);
    }

    @Override
    public void close() {
    }

    @Override
    public boolean hasMessages() {
        return true;
    }

    /**
     * Tells the id of a control by its name, which are in a struct ctl_info.
     */
    @Override
    public int ioctl(Emulator<?> emulator, long request, long argp) {
        if ((int) request != CTLIOCGINFO) {
            return super.ioctl(emulator, request, argp);
        }
        UnidbgPointer info = Objects.requireNonNull(UnidbgPointer.pointer(emulator, argp));
        String name = info.getString(4);
        if (!NETSRC_CTLNAME.equals(name)) {
            log.warn("There is no control {} in the kernel", name);
            return -UnixEmulator.ENOENT;
        }
        info.setInt(0, NETSRC_ID);
        return 0;
    }

    @Override
    public int connect(Pointer addr, int addrlen) {
        if (connected) {
            return -UnixEmulator.EISCONN;
        }
        if (addrlen != ADDRESS_SIZE) {
            return -UnixEmulator.EINVAL;
        }
        if (addr.getInt(4) != NETSRC_ID) {
            return -UnixEmulator.ENOENT;
        }
        connected = true;
        return 0;
    }

    @Override
    public int getsockname(Pointer addr, Pointer addrlen) {
        return -UnixEmulator.EOPNOTSUPP;
    }

    @Override
    public int getpeername(Pointer addr, Pointer addrlen) {
        if (!connected) {
            return -UnixEmulator.ENOTCONN;
        }
        ByteBuffer address = allocate(ADDRESS_SIZE);
        address.put((byte) ADDRESS_SIZE).put((byte) AF_SYSTEM).putShort(AF_SYS_CONTROL).putInt(NETSRC_ID).putInt(1); // the unit
        writeAddress(address.array(), addr, addrlen);
        return 0;
    }

    @Override
    protected int send(byte[] data, boolean dontWait, Pointer dest_addr, int addrlen) {
        if (!connected) {
            return -UnixEmulator.ENOTCONN;
        }
        if (data.length < REQUEST_SIZE) {
            return -UnixEmulator.EINVAL;
        }
        ByteBuffer request = allocate(data.length).put(data);
        if (request.getInt(0) != NETSRC_CURVERS) {
            return -UnixEmulator.EINVAL;
        }
        if (request.getInt(4) != 0) { // the index of an interface
            throw new UnsupportedOperationException(Inspector.inspectString(data, "The source address of one interface"));
        }
        byte[] ip;
        switch (data[9]) {
            case AF_INET:
                ip = Arrays.copyOfRange(data, 12, 16);
                break;
            case AF_INET6:
                ip = Arrays.copyOfRange(data, 16, 32);
                break;
            default:
                return -UnixEmulator.EINVAL;
        }
        InetAddress destination;
        try {
            destination = InetAddress.getByAddress(ip);
        } catch (UnknownHostException e) {
            throw new IllegalStateException(e);
        }
        if (destination.isAnyLocalAddress()) {
            return -UnixEmulator.EINVAL;
        }
        // Java makes an address for IPv4 of a mapped one, to which a socket for IPv6 has no way
        InetAddress source = destination.getAddress().length == ip.length ? UdpChannel.getSource(destination) : null;
        log.debug("send destination={}, source={}", destination, source);
        if (source == null) {
            return -UnixEmulator.EHOSTUNREACH;
        }
        incoming.add(createReply(destination, source), 0, REPLY_SIZE);
        totalReceived++;
        return data.length;
    }

    private static byte[] createReply(InetAddress destination, InetAddress source) {
        ByteBuffer reply = allocate(REPLY_SIZE);
        boolean ipv4 = source instanceof Inet4Address; // struct sockaddr_in or sockaddr_in6
        reply.put((byte) (ipv4 ? 16 : 28)).put((byte) (ipv4 ? AF_INET : AF_INET6));
        reply.position(ipv4 ? 4 : 8);
        reply.put(source.getAddress());
        reply.position(30); // behind the flags, of which there are none
        for (InetAddress address : new InetAddress[]{source, destination}) {
            int[] policy = getPolicy(address);
            reply.putShort((short) policy[3]).putShort((short) policy[2]);
        }
        return reply.array();
    }

    /**
     * How the kernel compares addresses, see in6_src.c: the first bits of one, how many these are, the precedence and the
     * label. The one with the most bits holds.
     */
    private static final int[][] POLICIES = {
            {1, 128, 60, 0}, // ::1
            {0xffff, 96, 30, 3}, // of IPv4
            {0, 96, 1, 10},
            {0x20010000, 32, 10, 5}, // Teredo
            {0x2002, 16, 20, 4}, // 6to4
            {0xfec0, 16, 1, 11},
            {0x3ffe, 16, 1, 12},
            {0xfc >> 1, 7, 50, 1}, // unique local addresses
            {0, 0, 40, 2}
    };

    private static int[] getPolicy(InetAddress address) {
        BigInteger number = new BigInteger(1, address.getAddress());
        if (address instanceof Inet4Address) {
            number = number.or(BigInteger.valueOf(0xffff).shiftLeft(32)); // ::ffff:0:0
        }
        for (int[] policy : POLICIES) {
            if (number.shiftRight(128 - policy[1]).equals(BigInteger.valueOf(policy[0]))) {
                return policy;
            }
        }
        throw new IllegalStateException("address=" + address); // the last one is for all
    }

    @Override
    protected int receive(Pointer buf, int len, boolean peek, Pointer src_addr, Pointer addrlen) {
        if (!connected) {
            return -UnixEmulator.ENOTCONN;
        }
        checkInput();
        if (incoming.count() == 0) {
            return 0; // the end
        }
        int size = incoming.getFirstSize();
        byte[] data = incoming.read(Math.min(len, size), true);
        buf.write(0, data, 0, data.length);
        if (!peek) {
            incoming.removeFirst();
        }
        return size;
    }

    @Override
    public int shutdown(int how) {
        return connected && how == TcpChannel.SHUT_WR ? -UnixEmulator.EOPNOTSUPP : super.shutdown(how);
    }

    @Override
    public int getPendingError() {
        return 0;
    }

    @Override
    public long getTotalInput() {
        return totalReceived;
    }

    @Override
    public long getTotalSpace() {
        return 0; // there always is some
    }

    @Override
    public boolean canRead() {
        return inputEnded || hasInput();
    }

    @Override
    protected boolean hasInput() {
        return !connected || incoming.count() > 0; // a read without a connection has an error to give
    }

    @Override
    protected int available() {
        return incoming.available();
    }

    @Override
    protected int getNextSize() {
        return Math.max(incoming.getFirstSize(), 0);
    }

    @Override
    protected boolean hasSpace() {
        return connected;
    }

    @Override
    protected boolean isConnected() {
        return connected;
    }

    @Override
    protected boolean isInputEnded() {
        return inputEnded;
    }

    @Override
    protected boolean isOutputEnded() {
        return false;
    }

    @Override
    protected void endInput() {
        incoming.clear();
        inputEnded = true;
    }

    @Override
    protected void endOutput() {
        throw new UnsupportedOperationException("shutdown " + this);
    }

    @Override
    protected int takeError() {
        return 0;
    }

    @Override
    public String toString() {
        return "ControlSocket@" + Integer.toHexString(hashCode());
    }

}
