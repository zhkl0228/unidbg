package com.github.unidbg.ios.mach;

import com.dd.plist.BinaryPropertyListWriter;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSObject;
import org.apache.commons.codec.digest.DigestUtils;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

/**
 * An agent that configd registers with the kernel for a resolver of the configuration of DNS, by which libnetwork knows of the
 * servers for the names of a path since iOS 10. Plugins/IPMonitor of configd has them, and bsd/net/network_agent.h of xnu the structure.
 */
public final class NetworkAgent {

    private static final int HEADER_SIZE = 216; // struct netagent
    private static final int UUID_SIZE = 16;
    private static final int NAME_SIZE = 32; // of the domain and the type

    private static final int FLAGS = 0xb; // registered, active and activated by the user, as macOS has it for the same agent

    private static final String TYPE = "DNSAgent";

    private final byte[] uuid;
    private final byte[] data;
    private final String domain;

    private NetworkAgent(String name, byte[] list, String domain) {
        this.uuid = DigestUtils.md5(name);
        this.data = ByteBuffer.allocate(HEADER_SIZE + list.length).order(ByteOrder.LITTLE_ENDIAN).put(uuid).put(toBytes("SystemConfig")).put(toBytes(TYPE)).put(name.getBytes(StandardCharsets.UTF_8)).
                putInt(HEADER_SIZE - 8, FLAGS).putInt(HEADER_SIZE - 4, list.length).array();
        System.arraycopy(list, 0, data, HEADER_SIZE, list.length);
        this.domain = domain;
    }

    /**
     * @param servers an array of addresses
     */
    static NetworkAgent createDefault(NSObject servers) {
        NSDictionary list = new NSDictionary();
        list.put("NameServers", servers);
        try {
            return new NetworkAgent(TYPE + "-_defaultDNS", BinaryPropertyListWriter.writeToArray(list), null);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    static NetworkAgent createMulticast(String domain) {
        return new NetworkAgent(TYPE + "(m)-" + domain, new byte[0], domain);
    }

    private static byte[] toBytes(String text) {
        return ByteBuffer.allocate(NAME_SIZE).put(text.getBytes(StandardCharsets.UTF_8)).array();
    }

    public byte[] getUuid() {
        return uuid;
    }

    public byte[] getData() {
        return data;
    }

    /**
     * Whether the agent is that of the path to a name: the one of a domain for the names in it, and the default one for any.
     *
     * @param host null for a path to an address, or to none
     */
    public boolean isFor(String host) {
        return domain == null || host != null && ("." + host).toLowerCase().endsWith("." + domain);
    }

}
