package com.github.unidbg.ios.mach;

import com.dd.plist.NSArray;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSObject;

import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.function.ToIntFunction;

/**
 * configd in its role behind dns_configuration_copy, which SCNetworkReachability asks for a name up to iOS 8: the servers for
 * names of the dynamic store, and what is left to multicast DNS. The values are those of an iPhone 5s with iOS 7.1.2, and
 * what came later is that of macOS; dnsinfo/dnsinfo_private.h of configd has the structures.
 */
public final class NameServerService extends XpcService {

    public static final String SERVICE_NAME = "com.apple.SystemConfiguration.DNSConfiguration";

    private static final long REQUEST_COPY = 0x10001;

    private static final int CONFIG_SIZE = 44, RESOLVER_SIZE = 96; // dns_config_t and dns_resolver_t
    private static final int DNSINFO_VERSION = 20170629;

    private static final int CONFIG_ATTRIBUTE_RESOLVER = 1;
    private static final int CONFIG_ATTRIBUTE_SCOPED_RESOLVER = 2;

    private static final int RESOLVER_ATTRIBUTE_DOMAIN = 10;
    private static final int RESOLVER_ATTRIBUTE_ADDRESS = 11;
    private static final int RESOLVER_ATTRIBUTE_OPTIONS = 14;
    private static final int RESOLVER_ATTRIBUTE_CONFIGURATION_ID = 15;
    private static final int RESOLVER_ATTRIBUTE_INTERFACE_NAME = 16;

    private static final int FLAGS_REQUEST_A_RECORDS = 0x2;
    private static final int REACHABLE_AND_DIRECT = 0x20002; // as SCNetworkReachability has it for the address of the server

    private static final String[] MULTICAST_DOMAINS = {"local", "254.169.in-addr.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa"};
    private static final int MULTICAST_TIMEOUT = 5;
    private static final int MULTICAST_ORDER = 300000, MULTICAST_ORDER_STEP = 200;

    private final DynamicStore store;
    private final ToIntFunction<String> interfaces;
    private final int systemVersion;

    /**
     * @param interfaces gives the index of one
     */
    public NameServerService(DynamicStore store, ToIntFunction<String> interfaces, int systemVersion) {
        this.store = store;
        this.interfaces = interfaces;
        this.systemVersion = systemVersion;
    }

    /**
     * @return the agents for the resolvers of the configuration: the first one that is for a name is the one of its path
     */
    public static List<NetworkAgent> createAgents(DynamicStore store) {
        NSDictionary dns = (NSDictionary) store.get("State:/Network/Global/DNS");
        if (dns == null) {
            return Collections.emptyList();
        }
        List<NetworkAgent> agents = new ArrayList<>();
        for (String domain : MULTICAST_DOMAINS) {
            agents.add(NetworkAgent.createMulticast(domain));
        }
        agents.add(NetworkAgent.createDefault(dns.get("ServerAddresses")));
        return agents;
    }

    @Override
    protected Map<String, Object> answer(Map<String, Object> request) {
        if ((long) request.get("request_op") != REQUEST_COPY) {
            throw new UnsupportedOperationException("Unknown request for the configuration of DNS: " + request);
        }
        NSDictionary network = (NSDictionary) store.get("State:/Network/Global/IPv4"), dns = (NSDictionary) store.get("State:/Network/Global/DNS");
        return network == null || dns == null ? Collections.emptyMap() : Collections.singletonMap("configuration", createConfiguration(network, dns));
    }

    private byte[] createConfiguration(NSDictionary network, NSDictionary dns) {
        NSObject[] servers = ((NSArray) dns.get("ServerAddresses")).getArray();
        String networkInterface = network.get("PrimaryInterface").toString();
        Attributes resolvers = new Attributes();
        resolvers.add(CONFIG_ATTRIBUTE_RESOLVER, createResolver(servers, networkInterface, 0, "Default: 0"));
        for (int i = 0; i < MULTICAST_DOMAINS.length; i++) {
            resolvers.add(CONFIG_ATTRIBUTE_RESOLVER, createMulticastResolver(MULTICAST_DOMAINS[i], i));
        }
        int scoped = systemVersion < 10 ? 0x1 : 0x1000;
        resolvers.add(CONFIG_ATTRIBUTE_SCOPED_RESOLVER, createResolver(servers, networkInterface, scoped, "Scoped: " + network.get("PrimaryService") + " 0"));

        boolean hasVersion = systemVersion >= 11;
        int count = 1 + MULTICAST_DOMAINS.length, pointers = count + 1 + 2 * servers.length; // that the client makes in the room behind
        ByteBuffer configuration = ByteBuffer.allocate(CONFIG_SIZE + (hasVersion ? 4 : 0) + 8 + resolvers.size());
        configuration.putInt(0, count).putInt(12, 1);
        configuration.order(ByteOrder.LITTLE_ENDIAN).putLong(24, 1); // the generation, which is not in the order of the network
        configuration.position(CONFIG_SIZE);
        if (hasVersion) {
            configuration.putInt(DNSINFO_VERSION);
        }
        return configuration.order(ByteOrder.BIG_ENDIAN).putInt(resolvers.size()).putInt(pointers * 8).put(resolvers.toByteArray()).array();
    }

    private byte[] createResolver(NSObject[] servers, String networkInterface, int flags, String id) {
        Attributes attributes = new Attributes();
        for (NSObject server : servers) {
            attributes.add(RESOLVER_ATTRIBUTE_ADDRESS, toSockaddr(server.toString()));
        }
        addId(attributes, id);
        if (systemVersion >= 11) {
            attributes.add(RESOLVER_ATTRIBUTE_INTERFACE_NAME, networkInterface);
        }
        ByteBuffer resolver = createResolver(attributes, flags);
        resolver.putInt(8, servers.length).putInt(64, interfaces.applyAsInt(networkInterface)).putInt(72, REACHABLE_AND_DIRECT);
        return resolver.array();
    }

    private byte[] createMulticastResolver(String domain, int index) {
        Attributes attributes = new Attributes();
        attributes.add(RESOLVER_ATTRIBUTE_DOMAIN, domain);
        attributes.add(RESOLVER_ATTRIBUTE_OPTIONS, "mdns");
        addId(attributes, "Multicast DNS: " + index);
        return createResolver(attributes, 0).putInt(56, MULTICAST_TIMEOUT).putInt(60, MULTICAST_ORDER + index * MULTICAST_ORDER_STEP).array();
    }

    private void addId(Attributes attributes, String id) {
        if (systemVersion >= 9) {
            attributes.add(RESOLVER_ATTRIBUTE_CONFIGURATION_ID, id);
        }
    }

    private static ByteBuffer createResolver(Attributes attributes, int flags) {
        ByteBuffer resolver = ByteBuffer.allocate(RESOLVER_SIZE + 4 + attributes.size());
        resolver.putInt(68, flags | FLAGS_REQUEST_A_RECORDS);
        resolver.position(RESOLVER_SIZE);
        resolver.putInt(attributes.size()).put(attributes.toByteArray());
        return resolver;
    }

    private static byte[] toSockaddr(String server) {
        try {
            byte[] ip = InetAddress.getByName(server).getAddress();
            boolean ipv4 = ip.length == 4;
            ByteBuffer address = ByteBuffer.allocate(ipv4 ? 16 : 28).put((byte) (ipv4 ? 16 : 28)).put((byte) (ipv4 ? 2 : 30));
            address.position(ipv4 ? 4 : 8);
            return address.put(ip).array();
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException(server, e);
        }
    }

    /**
     * Each has its type and size in front.
     */
    private static final class Attributes extends ByteArrayOutputStream {

        private static final int HEADER_SIZE = 8;

        void add(int type, String text) {
            add(type, (text + "\0").getBytes(StandardCharsets.UTF_8));
        }

        void add(int type, byte[] data) {
            int size = HEADER_SIZE + ((data.length + 3) & ~3);
            byte[] attribute = ByteBuffer.allocate(size).putInt(type).putInt(size).put(data).array();
            write(attribute, 0, attribute.length);
        }
    }

}
