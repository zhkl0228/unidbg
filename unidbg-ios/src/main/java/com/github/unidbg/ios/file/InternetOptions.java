package com.github.unidbg.ios.file;

import com.github.unidbg.ios.DarwinInterface;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.MulticastGroups;
import com.github.unidbg.unix.file.UdpChannel;
import com.sun.jna.Pointer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/**
 * The options of a socket in the level of its addresses, IPPROTO_IP or IPPROTO_IPV6. Only those about groups do something.
 */
final class InternetOptions {

    private static final int IPPROTO_IP = 0;
    private static final int IPPROTO_IPV6 = 41;

    private static final int IP_TOS = 3;
    private static final int IP_TTL = 4;
    private static final int IPV6_UNICAST_HOPS = 4;
    private static final int IPV6_TCLASS = 36;
    // These have the same numbers in both levels, by the names of IPv4
    private static final int IP_MULTICAST_IF = 9;
    private static final int IP_MULTICAST_TTL = 10;
    private static final int IP_MULTICAST_LOOP = 11;
    private static final int IP_ADD_MEMBERSHIP = 12;
    private static final int IP_DROP_MEMBERSHIP = 13;
    private static final int MCAST_JOIN_GROUP = 80;
    private static final int MCAST_LEAVE_GROUP = 81;

    /** IP_RECVOPTS, IP_RECVDSTADDR, IP_RECVIF, IP_RECVTTL, IP_RECVPKTINFO, IP_RECVTOS and IP_DONTFRAG. */
    private static final int[] IP_FLAGS = {5, 7, 20, 24, 26, 27, 28};
    /** IPV6_V6ONLY, IPV6_RECVTCLASS, IPV6_RECVHOPLIMIT, IPV6_RECVPKTINFO and IPV6_DONTFRAG. */
    private static final int[] IPV6_FLAGS = {27, 35, 37, 61, 62};

    private final int level;
    private final Map<Integer, Integer> numbers = new HashMap<>();
    private final Map<Integer, Integer> flags = new HashMap<>();
    private final UdpChannel channel;
    private final MulticastGroups groups;

    /**
     * @param channel null for a stream, which has no groups
     */
    InternetOptions(boolean ipv6, UdpChannel channel, Supplier<List<DarwinInterface>> interfaces) {
        this.level = ipv6 ? IPPROTO_IPV6 : IPPROTO_IP;
        this.channel = channel;
        this.groups = channel == null ? null : new MulticastGroups(channel, () -> getLinks(interfaces.get()), true);
        numbers.put(ipv6 ? IPV6_TCLASS : IP_TOS, 0);
        numbers.put(ipv6 ? IPV6_UNICAST_HOPS : IP_TTL, ipv6 ? -1 : 64);
        for (int flag : ipv6 ? IPV6_FLAGS : IP_FLAGS) {
            flags.put(flag, 0);
        }
        if (channel != null) {
            numbers.put(IP_MULTICAST_TTL, 1);
            flags.put(IP_MULTICAST_LOOP, 1);
        }
    }

    private static List<MulticastGroups.Link> getLinks(List<DarwinInterface> interfaces) {
        List<MulticastGroups.Link> links = new ArrayList<>();
        for (DarwinInterface networkInterface : interfaces) {
            for (InetAddress address : networkInterface.getAddresses()) {
                links.add(new MulticastGroups.Link(networkInterface.getIndex(), address));
            }
        }
        return links;
    }

    static boolean isLevel(int level) {
        return level == IPPROTO_IP || level == IPPROTO_IPV6;
    }

    /**
     * @return the negative errno for an option that the socket cannot have, else 0
     */
    int check(int level, int optname) {
        if (level != this.level) {
            return -UnixEmulator.EINVAL;
        }
        boolean forGroups = optname >= IP_MULTICAST_IF && optname <= IP_DROP_MEMBERSHIP || optname == MCAST_JOIN_GROUP || optname == MCAST_LEAVE_GROUP;
        return forGroups && channel == null ? -UnixEmulator.EOPNOTSUPP : 0;
    }

    /**
     * @return null for an option that is not known here
     */
    ByteBuffer get(int optname) {
        if (optname == IP_MULTICAST_IF) {
            return level == IPPROTO_IP ? ByteBuffer.wrap(groups.getSenderAddress()) : toBytes(groups.getSenderIndex());
        }
        Integer value = numbers.containsKey(optname) ? numbers.get(optname) : flags.get(optname);
        return value == null ? null : toBytes(value);
    }

    private static ByteBuffer toBytes(int value) {
        return SocketIO.allocate(4).putInt(value);
    }

    /**
     * @return 0, a negative errno, or null for an option that is not known here
     */
    Integer set(int optname, Pointer value, int size) throws IOException {
        if (numbers.containsKey(optname) || flags.containsKey(optname)) {
            return size == 0 ? -UnixEmulator.EINVAL : setNumber(optname, size < 4 ? value.getByte(0) & 0xff : value.getInt(0));
        }
        switch (optname) {
            case IP_MULTICAST_IF:
                return level == IPPROTO_IP ? groups.setSender(value, size) : size < 4 ? -UnixEmulator.EINVAL : groups.setSender(value.getInt(0));
            case IP_ADD_MEMBERSHIP:
            case IP_DROP_MEMBERSHIP:
                boolean join = optname == IP_ADD_MEMBERSHIP;
                return level == IPPROTO_IP ? groups.changeIp(join, value, Math.min(size, 8)) : groups.changeIp6(join, value, size); // a struct ip_mreq only
            case MCAST_JOIN_GROUP:
            case MCAST_LEAVE_GROUP:
                return changeGroup(optname == MCAST_JOIN_GROUP, value, size);
            default:
                return null;
        }
    }

    private int setNumber(int optname, int number) throws IOException {
        if (flags.containsKey(optname)) {
            flags.put(optname, number == 0 ? 0 : 1);
            if (optname == IP_MULTICAST_LOOP) {
                channel.setOption(StandardSocketOptions.IP_MULTICAST_LOOP, number != 0);
            }
            return 0;
        }
        if (optname == IP_MULTICAST_TTL) {
            if (number < (level == IPPROTO_IP ? 0 : -1) || number > 255) {
                return -UnixEmulator.EINVAL;
            }
            number = number == -1 ? 1 : number;
            channel.setOption(StandardSocketOptions.IP_MULTICAST_TTL, number);
        }
        numbers.put(optname, number);
        return 0;
    }

    private static final int GROUP_OFFSET = 4, GROUP_REQUEST_SIZE = GROUP_OFFSET + 128;

    /**
     * @param value a struct group_req: the index of the interface, and the address of the group
     */
    private int changeGroup(boolean join, Pointer value, int size) throws IOException {
        if (size < GROUP_REQUEST_SIZE) {
            return -UnixEmulator.EINVAL;
        }
        int index = value.getInt(0);
        if (index == 0) {
            return -UnixEmulator.EADDRNOTAVAIL;
        }
        byte[] ip = level == IPPROTO_IP ? value.getByteArray(GROUP_OFFSET + 4, 4) : value.getByteArray(GROUP_OFFSET + 8, 16);
        return groups.change(join, InetAddress.getByAddress(ip), index);
    }

}
