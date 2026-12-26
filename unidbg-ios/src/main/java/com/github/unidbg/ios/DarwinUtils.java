package com.github.unidbg.ios;

import com.github.unidbg.ios.file.SocketIO;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;

public class DarwinUtils {

    private static final Logger log = LoggerFactory.getLogger(DarwinUtils.class);

    static class NetworkIF {
        final NetworkInterface networkInterface;
        public NetworkIF(NetworkInterface networkInterface) {
            this.networkInterface = networkInterface;
        }
        @Override
        public String toString() {
            return networkInterface.getName();
        }
    }

    static List<NetworkIF> getNetworkIFs(boolean verbose) throws SocketException {
        Enumeration<NetworkInterface> enumeration = NetworkInterface.getNetworkInterfaces();
        List<NetworkIF> list = new ArrayList<>();
        while (enumeration.hasMoreElements()) {
            NetworkInterface networkInterface = enumeration.nextElement();
            if (networkInterface.getHardwareAddress() == null) {
                continue;
            }
            Enumeration<InetAddress> addressEnumeration = networkInterface.getInetAddresses();
            if (addressEnumeration.hasMoreElements()) {
                list.add(new NetworkIF(networkInterface));
            }
        }
        if (log.isDebugEnabled()) {
            log.debug("Return host network ifs: {}", list);
        }
        if (verbose) {
            System.out.println("Return host network ifs: " + list);
        }
        return list;
    }

    private static final int SIZE_OF_IF_MSGHDR = 112;
    private static final int SIZE_OF_IFA_MSGHDR = 20;
    private static final int SIZE_OF_SOCKADDR_DL = 20; // at least, with room for a name and an address of 12 bytes
    private static final int SIZE_OF_SOCKADDR_IN = 16;

    private static final byte RTM_VERSION = 5;
    private static final byte IFT_ETHER = 6;

    private static final int RTA_NETMASK = 0x4;
    private static final int RTA_IFP = 0x10;
    private static final int RTA_IFA = 0x20;
    private static final int RTA_BRD = 0x80;

    private static final int IFF_UP = 0x1;
    private static final int IFF_BROADCAST = 0x2;
    private static final int IFF_NOTRAILERS = 0x20;
    private static final int IFF_RUNNING = 0x40;
    private static final int IFF_SIMPLEX = 0x800;
    private static final int IFF_MULTICAST = 0x8000;

    private static final int RTF_CLONING = 0x100;

    /**
     * What sysctl gives for NET_RT_IFLIST: a message for each interface of the host, followed by those for its IPv4
     * addresses.
     */
    static byte[] getInterfaceList(boolean verbose) throws IOException {
        ByteArrayOutputStream list = new ByteArrayOutputStream();
        short index = 0;
        for (NetworkIF networkIF : getNetworkIFs(verbose)) {
            NetworkInterface networkInterface = networkIF.networkInterface;
            list.write(interfaceMessage(networkInterface, ++index));
            for (InterfaceAddress address : networkInterface.getInterfaceAddresses()) {
                if (address.getAddress() instanceof Inet4Address) {
                    list.write(addressMessage(address, index));
                }
            }
        }
        return list.toByteArray();
    }

    /**
     * An if_msghdr and the sockaddr_dl with the name and the hardware address.
     */
    private static byte[] interfaceMessage(NetworkInterface networkInterface, short index) throws SocketException {
        byte[] name = networkInterface.getName().getBytes(StandardCharsets.UTF_8);
        byte[] mac = networkInterface.getHardwareAddress();
        int flags = IFF_BROADCAST | IFF_NOTRAILERS | IFF_SIMPLEX;
        if (networkInterface.isUp()) {
            flags |= IFF_UP | IFF_RUNNING;
        }
        if (networkInterface.supportsMulticast()) {
            flags |= IFF_MULTICAST;
        }
        int size = Math.max(SIZE_OF_SOCKADDR_DL, align(8 + name.length + mac.length));
        ByteBuffer message = message(SIZE_OF_IF_MSGHDR + size, DarwinSyscall.RTM_IFINFO, RTA_IFP, flags, index);
        message.put(16, IFT_ETHER); // ifi_type
        message.putInt(24, networkInterface.getMTU());
        message.position(SIZE_OF_IF_MSGHDR);
        message.put((byte) size).put((byte) SocketIO.AF_LINK).putShort(index).put(IFT_ETHER);
        message.put((byte) name.length).put((byte) mac.length).put((byte) 0).put(name).put(mac);
        return message.array();
    }

    /**
     * An ifa_msghdr and up to three sockaddr_in: the netmask, which ends with its last byte that is not zero, the
     * address and the one for broadcasts, if there is one.
     */
    private static byte[] addressMessage(InterfaceAddress address, short index) {
        InetAddress broadcast = address.getBroadcast();
        int prefix = address.getNetworkPrefixLength();
        byte[] netmask = ByteBuffer.allocate(4).putInt((int) (0xffffffffL << (32 - prefix))).array();
        int netmaskSize = 4 + (prefix + 7) / 8;
        int size = SIZE_OF_IFA_MSGHDR + align(netmaskSize) + SIZE_OF_SOCKADDR_IN * (broadcast == null ? 1 : 2);
        int addresses = RTA_NETMASK | RTA_IFA | (broadcast == null ? 0 : RTA_BRD);
        ByteBuffer message = message(size, DarwinSyscall.RTM_NEWADDR, addresses, RTF_CLONING, index);
        message.position(SIZE_OF_IFA_MSGHDR);
        message.put((byte) netmaskSize).put((byte) SocketIO.AF_INET).putShort((short) 0).put(netmask, 0, netmaskSize - 4);
        message.position(SIZE_OF_IFA_MSGHDR + align(netmaskSize));
        putAddress(message, address.getAddress());
        if (broadcast != null) {
            putAddress(message, broadcast);
        }
        return message.array();
    }

    /**
     * The start that if_msghdr and ifa_msghdr have in common.
     */
    private static ByteBuffer message(int size, int type, int addresses, int flags, short index) {
        ByteBuffer message = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
        message.putShort((short) size).put(RTM_VERSION).put((byte) type).putInt(addresses).putInt(flags).putShort(index);
        return message;
    }

    private static void putAddress(ByteBuffer message, InetAddress address) {
        message.put((byte) SIZE_OF_SOCKADDR_IN).put((byte) SocketIO.AF_INET).putShort((short) 0).put(address.getAddress()).putLong(0);
    }

    private static int align(int size) {
        return (size + 3) & ~3;
    }

}
