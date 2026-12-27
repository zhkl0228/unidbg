package com.github.unidbg.ios;

import com.github.unidbg.unix.file.UdpChannel;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InterfaceAddress;
import java.net.NetworkInterface;
import java.net.UnknownHostException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

/**
 * A network interface as native code sees it.
 */
public class DarwinInterface {

    /**
     * An address with its network.
     */
    public static class Address {
        final InetAddress ip;
        final int prefix;
        public Address(InetAddress ip, int prefix) {
            this.ip = ip;
            this.prefix = prefix;
        }
        byte[] getNetmask() {
            byte[] mask = new byte[ip.getAddress().length];
            for (int i = 0; i < prefix; i++) {
                mask[i / 8] |= (byte) (0x80 >> i % 8);
            }
            return mask;
        }
        InetAddress getSubnetMask() {
            return toAddress(getNetmask());
        }
        InetAddress getNetwork() {
            return getNetwork(ip);
        }
        private InetAddress getNetwork(InetAddress address) {
            byte[] bits = address.getAddress(), mask = getNetmask();
            for (int i = 0; i < bits.length; i++) {
                bits[i] &= mask[i];
            }
            return toAddress(bits);
        }
        boolean isNear(InetAddress other) {
            return ip.getClass() == other.getClass() && getNetwork(other).equals(getNetwork());
        }
        InetAddress getBroadcast() {
            byte[] bits = ip.getAddress(), mask = getNetmask();
            for (int i = 0; i < bits.length; i++) {
                bits[i] |= (byte) ~mask[i];
            }
            return toAddress(bits);
        }
        /**
         * @return the first address of the network, where a router usually is: Java does not tell the one of the host
         */
        InetAddress getRouter() {
            byte[] bits = getNetwork().getAddress();
            bits[bits.length - 1] |= 1;
            return toAddress(bits);
        }
        private static InetAddress toAddress(byte[] bits) {
            try {
                return InetAddress.getByAddress(bits);
            } catch (UnknownHostException e) {
                throw new IllegalStateException(e);
            }
        }
        @Override
        public String toString() {
            return ip.getHostAddress() + "/" + prefix;
        }
    }

    public static final int IFF_UP = 0x1;
    public static final int IFF_BROADCAST = 0x2;
    public static final int IFF_LOOPBACK = 0x8;
    public static final int IFF_NOTRAILERS = 0x20;
    public static final int IFF_RUNNING = 0x40;
    public static final int IFF_SIMPLEX = 0x800;
    public static final int IFF_MULTICAST = 0x8000;

    private static final int IFRTYPE_FUNCTIONAL_LOOPBACK = 1;
    private static final int IFRTYPE_FUNCTIONAL_WIFI_INFRA = 3;

    final String name;
    final int index;
    final int flags;
    final int mtu;
    final byte[] mac; // empty when it has none
    final List<Address> addresses;

    public DarwinInterface(String name, int index, int flags, int mtu, byte[] mac, Address... addresses) {
        this.name = name;
        this.index = index;
        this.flags = flags;
        this.mtu = mtu;
        this.mac = mac;
        this.addresses = Arrays.asList(addresses);
    }

    /**
     * What an iPhone 5s has: lo0, and en0 for the WiFi, which has the addresses with which the host reaches the internet, and
     * the hardware address that iOS shows to apps. Its other interfaces have no address that would be of use.
     */
    static List<DarwinInterface> getDefaults() throws IOException {
        List<Address> addresses = new ArrayList<>();
        for (String destination : new String[]{"8.8.8.8", "2001:4860:4860::8888"}) { // nothing is sent there
            InetAddress source = UdpChannel.getSource(InetAddress.getByName(destination));
            NetworkInterface networkInterface = source == null ? null : NetworkInterface.getByInetAddress(source);
            if (networkInterface != null) {
                for (InterfaceAddress address : networkInterface.getInterfaceAddresses()) {
                    if (address.getAddress().equals(source)) {
                        addresses.add(new Address(source, address.getNetworkPrefixLength()));
                    }
                }
            }
        }
        return Arrays.asList(
                new DarwinInterface("lo0", 1, IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_MULTICAST, 16384, new byte[0],
                        new Address(InetAddress.getByName("127.0.0.1"), 8), new Address(InetAddress.getByName("::1"), 128)),
                new DarwinInterface("en0", 8, IFF_UP | IFF_BROADCAST | IFF_NOTRAILERS | IFF_RUNNING | IFF_SIMPLEX | IFF_MULTICAST, 1500,
                        new byte[]{2, 0, 0, 0, 0, 0}, addresses.toArray(new Address[0])));
    }

    /**
     * @param family the class of the address
     * @return null when it has none
     */
    final Address getAddress(Class<? extends InetAddress> family) {
        for (Address address : addresses) {
            if (address.ip.getClass() == family) {
                return address;
            }
        }
        return null;
    }

    public final List<InetAddress> getAddresses() {
        return addresses.stream().map(address -> address.ip).collect(Collectors.toList());
    }

    final boolean isLoopback() {
        return (flags & IFF_LOOPBACK) != 0;
    }

    /**
     * @return what if_functional_type of the kernel tells: every other interface than the loopback counts as WiFi
     */
    final int getFunctionalType() {
        return isLoopback() ? IFRTYPE_FUNCTIONAL_LOOPBACK : IFRTYPE_FUNCTIONAL_WIFI_INFRA;
    }

    public final String getName() {
        return name;
    }

    public final int getIndex() {
        return index;
    }

    public final int getFlags() {
        return flags;
    }

    /**
     * @param ip one of the host, which a socket is bound to
     */
    public final boolean hasAddress(InetAddress ip) {
        for (Address address : addresses) {
            if (address.ip.equals(ip)) {
                return true;
            }
        }
        return false;
    }

    @Override
    public String toString() {
        return name + addresses;
    }

}
