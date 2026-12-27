package com.github.unidbg.ios;

import com.github.unidbg.ios.DarwinInterface.Address;
import com.github.unidbg.ios.file.SocketIO;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.utils.Inspector;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

/**
 * The messages that the kernel has about interfaces and routes, as net/route.h and net/if.h define them. The values are those of
 * an iPhone 5s with iOS 7.1.2.
 */
public final class RouteMessages {

    private static final int SIZE_OF_IF_MSGHDR = 112;
    private static final int SIZE_OF_IFA_MSGHDR = 20;
    private static final int SIZE_OF_RT_MSGHDR = 92;

    private static final int SIZE_OF_SOCKADDR_DL = 20; // at least, with room for a name and an address of 12 bytes
    private static final int SIZE_OF_SOCKADDR_IN = 16;
    private static final int SIZE_OF_SOCKADDR_IN6 = 28;

    private static final byte RTM_VERSION = 5;
    private static final byte RTM_GET = 0x4;
    private static final byte RTM_GET_SILENT = 0x11;

    private static final int RTA_DST = 0x1;
    private static final int RTA_GATEWAY = 0x2;
    private static final int RTA_NETMASK = 0x4;
    private static final int RTA_IFP = 0x10;
    private static final int RTA_IFA = 0x20;
    private static final int RTA_BRD = 0x80;

    private static final int RTF_UP = 0x1;
    private static final int RTF_GATEWAY = 0x2;
    private static final int RTF_HOST = 0x4;
    private static final int RTF_DONE = 0x40;
    private static final int RTF_CLONING = 0x100;
    private static final int RTF_LLINFO = 0x400;
    private static final int RTF_STATIC = 0x800;
    private static final int RTF_PRCLONING = 0x10000;
    private static final int RTF_LOCAL = 0x200000;
    private static final int RTF_IFSCOPE = 0x1000000;

    private static final byte IFT_ETHER = 6;
    private static final byte IFT_LOOP = 24;

    static final int ANY_SCOPE = 0;

    private RouteMessages() {
    }

    /**
     * What sysctl gives for NET_RT_IFLIST: a message for each interface, followed by those for its addresses.
     */
    static byte[] getInterfaceList(List<DarwinInterface> interfaces) throws IOException {
        ByteArrayOutputStream list = new ByteArrayOutputStream();
        for (DarwinInterface networkInterface : interfaces) {
            list.write(interfaceMessage(networkInterface));
            for (Address address : networkInterface.addresses) {
                list.write(addressMessage(networkInterface, address));
            }
        }
        return list.toByteArray();
    }

    /**
     * An if_msghdr and the sockaddr_dl with the name and the hardware address.
     */
    private static byte[] interfaceMessage(DarwinInterface networkInterface) {
        byte[] link = toLink(networkInterface, networkInterface.name, networkInterface.mac);
        ByteBuffer message = message(SIZE_OF_IF_MSGHDR + link.length, DarwinSyscall.RTM_IFINFO, networkInterface.index, networkInterface.flags, RTA_IFP);
        message.position(16);
        message.put(getType(networkInterface)).putShort((short) 0).put((byte) networkInterface.mac.length);
        message.put((byte) (networkInterface.isLoopback() ? 4 : 14)); // of the header of a packet
        message.putInt(24, networkInterface.mtu);
        message.position(SIZE_OF_IF_MSGHDR);
        return message.put(link).array();
    }

    private static byte getType(DarwinInterface networkInterface) {
        return networkInterface.isLoopback() ? IFT_LOOP : IFT_ETHER;
    }

    private static byte[] toLink(DarwinInterface networkInterface, String interfaceName, byte[] mac) {
        byte[] name = interfaceName.getBytes(StandardCharsets.UTF_8);
        int size = Math.max(SIZE_OF_SOCKADDR_DL, align(8 + name.length + mac.length));
        ByteBuffer link = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
        link.put((byte) size).put((byte) SocketIO.AF_LINK).putShort((short) networkInterface.index).put(getType(networkInterface));
        link.put((byte) name.length).put((byte) mac.length).put((byte) 0).put(name).put(mac);
        return link.array();
    }

    /**
     * An ifa_msghdr, the netmask, the address, and the one for broadcasts, which for a loopback is its own.
     */
    private static byte[] addressMessage(DarwinInterface networkInterface, Address address) {
        InetAddress broadcast = networkInterface.isLoopback() ? address.ip : address.getBroadcast();
        boolean ipv4 = address.ip instanceof Inet4Address, hasBroadcast = ipv4 || networkInterface.isLoopback();
        byte[] addresses = join(toNetmask(address, (byte) (ipv4 ? SocketIO.AF_INET : SocketIO.AF_INET6), (byte) 0), toSockaddr(address.ip), hasBroadcast ? toSockaddr(broadcast) : new byte[0]);
        ByteBuffer message = message(SIZE_OF_IFA_MSGHDR + addresses.length, DarwinSyscall.RTM_NEWADDR, networkInterface.index, RTF_CLONING, RTA_NETMASK | RTA_IFA | (hasBroadcast ? RTA_BRD : 0));
        message.position(SIZE_OF_IFA_MSGHDR);
        return message.put(addresses).array();
    }

    /**
     * Looks up the route to an address, as SCNetworkReachability does.
     *
     * @param request an rt_msghdr with the destination and an empty sockaddr_dl, and perhaps with an interface as the scope
     * @return the message that comes back
     */
    public static byte[] getRoute(byte[] request, List<DarwinInterface> interfaces) {
        ByteBuffer header = ByteBuffer.wrap(request).order(ByteOrder.LITTLE_ENDIAN);
        // for a RTM_GET the answer goes to all sockets
        if (request[2] != RTM_VERSION || request[3] != RTM_GET_SILENT || header.getInt(12) != (RTA_DST | RTA_IFP)) {
            throw new UnsupportedOperationException(Inspector.inspectString(request, "Unknown message for a route"));
        }
        int scope = (header.getInt(8) & RTF_IFSCOPE) == 0 ? ANY_SCOPE : header.getShort(4);
        Route route = findRoute(getAddress(request, SIZE_OF_RT_MSGHDR), interfaces, scope);
        if (route == null) {
            byte[] answer = request.clone();
            answer[3] = RTM_GET;
            ByteBuffer.wrap(answer).order(ByteOrder.LITTLE_ENDIAN).putInt(24, UnixEmulator.ESRCH);
            return answer;
        }
        byte[] answer = route.toMessage();
        System.arraycopy(request, 16, answer, 16, 8); // the pid and the number of the message
        return answer;
    }

    private static InetAddress getAddress(byte[] data, int offset) {
        try {
            switch (data[offset + 1]) {
                case SocketIO.AF_INET:
                    return InetAddress.getByAddress(Arrays.copyOfRange(data, offset + 4, offset + 8));
                case SocketIO.AF_INET6:
                    return Inet6Address.getByAddress(null, Arrays.copyOfRange(data, offset + 8, offset + 24), -1);
                default:
                    throw new UnsupportedOperationException(Inspector.inspectString(data, "Unknown family of an address at " + offset));
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * @param scope the index of the interface that it has to go through, unless it is one to an address of the device
     * @return null when there is none
     */
    static Route findRoute(InetAddress destination, List<DarwinInterface> interfaces, int scope) {
        List<DarwinInterface> usable = interfaces.stream().filter(i -> scope == ANY_SCOPE || i.index == scope || i.isLoopback()).collect(Collectors.toList());
        DarwinInterface loopback = null, outside = null;
        for (DarwinInterface networkInterface : usable) {
            if (networkInterface.isLoopback()) {
                loopback = networkInterface;
            } else if (outside == null && networkInterface.getAddress(destination.getClass()) != null) {
                outside = networkInterface;
            }
        }
        for (DarwinInterface networkInterface : interfaces) {
            for (Address address : networkInterface.addresses) {
                if (address.ip.equals(destination)) {
                    int flags = networkInterface != loopback ? RTF_STATIC : destination instanceof Inet4Address ? RTF_LOCAL : RTF_LOCAL | RTF_LLINFO;
                    byte[] gateway = toSockaddr(loopback.getAddress(destination.getClass()).ip);
                    return new Route(loopback, flags | RTF_HOST, toSockaddr(destination), gateway, new byte[0], address);
                }
            }
        }
        for (DarwinInterface networkInterface : usable) {
            for (Address address : networkInterface.addresses) {
                if (address.isNear(destination)) {
                    byte[] gateway = networkInterface == loopback ? toSockaddr(address.ip) : toLink(networkInterface, "", new byte[0]);
                    return new Route(networkInterface, RTF_STATIC | RTF_CLONING, toSockaddr(address.getNetwork()), gateway, toNetmask(address, (byte) -1, (byte) -1), address);
                }
            }
        }
        if (outside == null) {
            return null;
        }
        Address source = outside.getAddress(destination.getClass());
        if (destination.isLinkLocalAddress()) {
            Address nearby = new Address(destination, 16);
            return new Route(outside, RTF_STATIC | RTF_CLONING, toSockaddr(nearby.getNetwork()), toLink(outside, "", new byte[0]), toNetmask(nearby, (byte) -1, (byte) -1), source);
        }
        byte[] everywhere = toSockaddr(source.ip);
        Arrays.fill(everywhere, 2, everywhere.length, (byte) 0);
        return new Route(outside, RTF_GATEWAY | RTF_STATIC | RTF_PRCLONING, everywhere, toSockaddr(source.getRouter()), new byte[4], source);
    }

    static final class Route {
        final DarwinInterface networkInterface;
        private final int flags;
        private final byte[] destination, gateway, netmask;
        private final Address source;

        /**
         * @param netmask empty for the route to one address
         */
        private Route(DarwinInterface networkInterface, int flags, byte[] destination, byte[] gateway, byte[] netmask, Address source) {
            this.networkInterface = networkInterface;
            this.flags = flags;
            this.destination = destination;
            this.gateway = gateway;
            this.netmask = netmask;
            this.source = source;
        }

        /**
         * @return whether it leads to an address of the device
         */
        boolean isLocal() {
            return networkInterface.isLoopback() && (flags & RTF_HOST) != 0;
        }

        /**
         * @return whether no router is in between
         */
        boolean isDirect() {
            return (flags & RTF_GATEWAY) == 0;
        }

        /**
         * An rt_msghdr and the addresses.
         */
        private byte[] toMessage() {
            byte[] addresses = join(destination, gateway, netmask, toLink(networkInterface, networkInterface.name, networkInterface.mac), toSockaddr(source.ip));
            ByteBuffer message = ByteBuffer.allocate(SIZE_OF_RT_MSGHDR + addresses.length).order(ByteOrder.LITTLE_ENDIAN);
            message.putShort((short) message.capacity()).put(RTM_VERSION).put(RTM_GET).putInt(networkInterface.index);
            message.putInt(flags | RTF_UP | RTF_DONE);
            message.putInt(RTA_DST | RTA_GATEWAY | (netmask.length == 0 ? 0 : RTA_NETMASK) | RTA_IFP | RTA_IFA);
            message.putInt(40, networkInterface.mtu);
            message.position(SIZE_OF_RT_MSGHDR);
            return message.put(addresses).array();
        }
    }

    /**
     * The start that if_msghdr and ifa_msghdr have in common.
     */
    private static ByteBuffer message(int size, int type, int index, int flags, int addresses) {
        ByteBuffer message = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
        message.putShort((short) size).put(RTM_VERSION).put((byte) type).putInt(addresses).putInt(flags).putShort((short) index);
        return message;
    }

    private static byte[] toSockaddr(InetAddress address) {
        boolean ipv4 = address instanceof Inet4Address;
        ByteBuffer buffer = ByteBuffer.allocate(ipv4 ? SIZE_OF_SOCKADDR_IN : SIZE_OF_SOCKADDR_IN6);
        buffer.put((byte) buffer.capacity()).put((byte) (ipv4 ? SocketIO.AF_INET : SocketIO.AF_INET6));
        buffer.position(ipv4 ? 4 : 8);
        return buffer.put(address.getAddress()).array();
    }

    /**
     * One for IPv4 ends with its last byte that is not zero.
     *
     * @param filler for the bytes in front of the bits, which a route has as ones
     */
    private static byte[] toNetmask(Address address, byte family, byte filler) {
        byte[] bits = address.getNetmask();
        if (bits.length == 16) {
            ByteBuffer netmask = ByteBuffer.allocate(SIZE_OF_SOCKADDR_IN6).put((byte) SIZE_OF_SOCKADDR_IN6).put((byte) SocketIO.AF_INET6);
            netmask.position(8);
            return netmask.put(bits).array();
        }
        int size = 4 + (address.prefix + 7) / 8;
        ByteBuffer netmask = ByteBuffer.allocate(align(size)).put((byte) size).put(family).put(filler).put(filler);
        return netmask.put(bits, 0, size - 4).array();
    }

    private static byte[] join(byte[]... parts) {
        ByteArrayOutputStream joined = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            joined.write(part, 0, part.length);
        }
        return joined.toByteArray();
    }

    private static int align(int size) {
        return (size + 3) & ~3;
    }

}
