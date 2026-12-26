package com.github.unidbg.ios;

import com.dd.plist.NSDictionary;
import com.dd.plist.NSObject;
import com.dd.plist.PropertyListParser;
import com.github.unidbg.ios.mach.DynamicStore;

import java.io.InputStream;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

/**
 * What configd tells of the network: the store of a device, in /ios/dynamic_store.plist, with the interfaces that there are here.
 */
final class NetworkConfiguration {

    private static final String SERVICES = "Setup:/Network/Service/";

    private final DynamicStore store = new DynamicStore();
    private final NSDictionary values;

    private NetworkConfiguration(NSDictionary values) {
        this.values = values;
    }

    static DynamicStore createStore(List<DarwinInterface> interfaces) {
        NetworkConfiguration configuration;
        try (InputStream input = Objects.requireNonNull(NetworkConfiguration.class.getResourceAsStream("/ios/dynamic_store.plist"))) {
            configuration = new NetworkConfiguration((NSDictionary) PropertyListParser.parse(input));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
        configuration.addInterfaces(interfaces);
        return configuration.store;
    }

    private void addInterfaces(List<DarwinInterface> interfaces) {
        values.forEach(store::set);
        store.set("State:/Network/Interface", Collections.singletonMap("Interfaces", interfaces.stream().map(DarwinInterface::getName).collect(Collectors.toList())));
        boolean hasPrimary = false;
        for (DarwinInterface networkInterface : interfaces) {
            List<DarwinInterface.Address> ipv4 = getAddresses(networkInterface, Inet4Address.class);
            List<DarwinInterface.Address> ipv6 = getAddresses(networkInterface, Inet6Address.class);
            String prefix = "State:/Network/Interface/" + networkInterface.name;
            if (!ipv4.isEmpty()) {
                NSDictionary state = getIPv4(ipv4);
                state.put("BroadcastAddresses", collect(ipv4, address -> getText(networkInterface.isLoopback() ? address.ip : address.getBroadcast())));
                store.set(prefix + "/IPv4", state);
            }
            if (!ipv6.isEmpty()) {
                NSDictionary state = new NSDictionary();
                state.put("Addresses", collect(ipv6, address -> getText(address.ip)));
                state.put("Flags", collect(ipv6, address -> 0));
                state.put("PrefixLength", collect(ipv6, address -> address.prefix));
                store.set(prefix + "/IPv6", state);
            }
            String service = findService(networkInterface.name);
            if (!hasPrimary && !ipv4.isEmpty() && service != null) {
                hasPrimary = true;
                setPrimary(networkInterface.name, service, ipv4);
            }
        }
    }

    /**
     * The router is also the one that resolves names, as with most of them at home.
     */
    private void setPrimary(String name, String service, List<DarwinInterface.Address> addresses) {
        String router = getText(addresses.get(0).getRouter());
        String mac = "02:00:00:00:00:00"; // as iOS shows any
        NSDictionary state = getIPv4(addresses);
        state.put("ARPResolvedHardwareAddress", mac);
        state.put("ARPResolvedIPAddress", router);
        state.put("InterfaceName", name);
        state.put("NetworkSignature", "IPv4.Router=" + router + ";IPv4.RouterHardwareAddress=" + mac);
        state.put("Router", router);
        store.set("State:/Network/Service/" + service + "/IPv4", state);

        NSDictionary global = new NSDictionary();
        global.put("PrimaryInterface", name);
        global.put("PrimaryService", service);
        global.put("Router", router);
        store.set("State:/Network/Global/IPv4", global);

        Map<String, List<String>> dns = Collections.singletonMap("ServerAddresses", Collections.singletonList(router));
        store.set("State:/Network/Service/" + service + "/DNS", dns);
        store.set("State:/Network/Global/DNS", dns);
    }

    /**
     * @return the id of the network service that uses the interface, null without one
     */
    private String findService(String name) {
        String suffix = "/Interface";
        for (Map.Entry<String, NSObject> entry : values.entrySet()) {
            String key = entry.getKey();
            if (key.startsWith(SERVICES) && key.endsWith(suffix) && name.equals(((NSDictionary) entry.getValue()).get("DeviceName").toString())) {
                return key.substring(SERVICES.length(), key.length() - suffix.length());
            }
        }
        return null;
    }

    private static NSDictionary getIPv4(List<DarwinInterface.Address> addresses) {
        NSDictionary state = new NSDictionary();
        state.put("Addresses", collect(addresses, address -> getText(address.ip)));
        state.put("SubnetMasks", collect(addresses, address -> getText(address.getSubnetMask())));
        return state;
    }

    private static List<DarwinInterface.Address> getAddresses(DarwinInterface networkInterface, Class<? extends InetAddress> family) {
        return networkInterface.addresses.stream().filter(address -> address.ip.getClass() == family).collect(Collectors.toList());
    }

    private static List<Object> collect(List<DarwinInterface.Address> addresses, Function<DarwinInterface.Address, Object> getter) {
        List<Object> all = new ArrayList<>();
        addresses.forEach(address -> all.add(getter.apply(address)));
        return all;
    }

    /**
     * As inet_ntop has it: with :: in place of the longest run of zeros, where Java writes them all.
     */
    private static String getText(InetAddress ip) {
        if (ip instanceof Inet4Address) {
            return ip.getHostAddress();
        }
        ByteBuffer groups = ByteBuffer.wrap(ip.getAddress());
        int start = 0, length = 0;
        for (int i = 0; i < 8; i++) {
            int end = i;
            while (end < 8 && groups.getShort(end * 2) == 0) {
                end++;
            }
            if (end - i > length) {
                start = i;
                length = end - i;
            }
        }
        return length < 2 ? join(groups, 0, 8) : join(groups, 0, start) + "::" + join(groups, start + length, 8);
    }

    private static String join(ByteBuffer groups, int from, int to) {
        return IntStream.range(from, to).mapToObj(i -> Integer.toHexString(groups.getShort(i * 2) & 0xffff)).collect(Collectors.joining(":"));
    }

}
