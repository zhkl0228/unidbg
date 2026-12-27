package com.github.unidbg.unix.file;

import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;

import java.io.IOException;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.StandardSocketOptions;
import java.net.UnknownHostException;
import java.nio.channels.MembershipKey;
import java.util.ArrayList;
import java.util.List;

/**
 * The groups that a UDP socket of the guest receives datagrams of, and how it sends to groups. The network interfaces are those
 * of the guest: behind each is that of the host with the same address, or if there is none the one on the way to the group.
 */
public final class MulticastGroups {

    /**
     * A network interface of the guest.
     */
    public static final class Link {
        private final int index;
        private final InetAddress address;

        public Link(int index, InetAddress address) {
            this.index = index;
            this.address = address;
        }

        private NetworkInterface getHost(InetAddress group) throws IOException {
            NetworkInterface found = NetworkInterface.getByInetAddress(address);
            if (found != null) {
                return found;
            }
            InetAddress source = UdpChannel.getSource(group);
            return source == null ? null : NetworkInterface.getByInetAddress(source);
        }
    }

    public interface Links {
        List<Link> get() throws IOException;
    }

    private static final class Membership {
        private final InetAddress group;
        private final Link link;
        private final MembershipKey key;

        private Membership(InetAddress group, Link link, MembershipKey key) {
            this.group = group;
            this.link = link;
            this.key = key;
        }
    }

    private final UdpChannel channel;
    private final Links links;
    private final boolean darwin;
    private final List<Membership> memberships = new ArrayList<>();

    /**
     * @param darwin whether to do as Darwin where that is not as Linux
     */
    public MulticastGroups(UdpChannel channel, Links links, boolean darwin) {
        this.channel = channel;
        this.links = links;
        this.darwin = darwin;
    }

    private static final int IP_SIZE = 4, IP6_SIZE = 16;

    private static InetAddress readAddress(Pointer pointer, int offset, int size) throws UnknownHostException {
        return InetAddress.getByAddress(pointer.getByteArray(offset, size));
    }

    /**
     * @param index of the interface, 0 for the one that has the address
     * @param local 0.0.0.0 for no address
     * @return null when there is none
     */
    private Link findLink(int index, InetAddress local) throws IOException {
        return links.get().stream().filter(link -> index == 0 ? link.address.equals(local) : link.index == index).findFirst().orElse(null);
    }

    /**
     * @return the interface that leads to the group
     */
    private Link findRoute(InetAddress group) throws IOException {
        InetAddress source = UdpChannel.getSource(group);
        Link found = null;
        for (Link link : links.get()) {
            if (link.address.equals(source)) {
                return link;
            }
            if (found == null && !link.address.isLoopbackAddress()) {
                found = link;
            }
        }
        return found;
    }

    /**
     * @param value a struct ip_mreq or ip_mreqn: the group, the address of the interface, and in the latter its index
     * @return 0 or a negative errno
     */
    public int changeIp(boolean join, Pointer value, int size) throws IOException {
        if (size < 2 * IP_SIZE) {
            return -UnixEmulator.EINVAL;
        }
        int index = size < 3 * IP_SIZE ? 0 : value.getInt(2 * IP_SIZE);
        return change(join, readAddress(value, 0, IP_SIZE), index, readAddress(value, IP_SIZE, IP_SIZE));
    }

    /**
     * @param value a struct ipv6_mreq: the group and the index of the interface
     */
    public int changeIp6(boolean join, Pointer value, int size) throws IOException {
        return size < IP6_SIZE + 4 ? -UnixEmulator.EINVAL : change(join, readAddress(value, 0, IP6_SIZE), value.getInt(IP6_SIZE));
    }

    /**
     * @param index of the interface, 0 for that on the way to the group
     */
    public int change(boolean join, InetAddress group, int index) throws IOException {
        return change(join, group, index, null);
    }

    private int change(boolean join, InetAddress group, int index, InetAddress local) throws IOException {
        if (!group.isMulticastAddress()) {
            return -UnixEmulator.EINVAL;
        }
        boolean isAny = index == 0 && (local == null || local.isAnyLocalAddress());
        Link link = isAny ? findRoute(group) : findLink(index, local);
        int noInterface = darwin ? UnixEmulator.EADDRNOTAVAIL : UnixEmulator.ENODEV;
        boolean leavesAny = darwin && !join && index == 0 && (isAny || link == null); // the first one that it finds
        if (link == null && !leavesAny) {
            return join || isAny ? -noInterface : -UnixEmulator.EADDRNOTAVAIL;
        }
        Membership membership = memberships.stream().filter(member -> member.group.equals(group) && (leavesAny || member.link.index == link.index)).findFirst().orElse(null);
        if (!join) {
            if (membership == null) {
                return -UnixEmulator.EADDRNOTAVAIL;
            }
            membership.key.drop();
            memberships.remove(membership);
            return 0;
        }
        if (membership != null) {
            return -UnixEmulator.EADDRINUSE;
        }
        NetworkInterface host = link.getHost(group);
        if (host == null) {
            return -noInterface;
        }
        memberships.add(new Membership(group, link, channel.join(group, host)));
        return 0;
    }

    private byte[] senderAddress = new byte[IP_SIZE];
    private int senderIndex; // 0 for that on the way to a group

    /**
     * @return the address of the interface that datagrams to groups leave by, 0.0.0.0 when that is not set
     */
    public byte[] getSenderAddress() {
        return senderAddress;
    }

    /**
     * @return the index of the interface that datagrams to groups leave by, 0 when that is not set
     */
    public int getSenderIndex() {
        return senderIndex;
    }

    /**
     * @param value the address of the interface, or a struct ip_mreq or ip_mreqn, of which the group means nothing
     * @return 0 or a negative errno
     */
    public int setSender(Pointer value, int size) throws IOException {
        if (size < IP_SIZE) {
            return -UnixEmulator.EINVAL;
        }
        InetAddress local = readAddress(value, size < 2 * IP_SIZE ? 0 : IP_SIZE, IP_SIZE);
        int index = size < 3 * IP_SIZE ? 0 : value.getInt(2 * IP_SIZE);
        return setSender(index, local, UnixEmulator.EADDRNOTAVAIL);
    }

    public int setSender(int index) throws IOException {
        return setSender(index, InetAddress.getByAddress(new byte[IP_SIZE]), darwin ? UnixEmulator.EINVAL : UnixEmulator.ENODEV);
    }

    private static final byte[] ALL_HOSTS = {(byte) 224, 0, 0, 1};

    private int setSender(int index, InetAddress local, int noInterface) throws IOException {
        InetAddress group = InetAddress.getByAddress(ALL_HOSTS);
        boolean isAny = index == 0 && local.isAnyLocalAddress();
        if (isAny && senderIndex == 0) {
            return 0;
        }
        Link link = isAny ? findRoute(group) : findLink(index, local);
        NetworkInterface host = link == null ? null : link.getHost(group);
        if (host == null) {
            return -noInterface;
        }
        channel.setOption(StandardSocketOptions.IP_MULTICAST_IF, host);
        senderIndex = isAny ? 0 : link.index;
        senderAddress = (darwin && !isAny ? link.address : local).getAddress();
        return 0;
    }
}
