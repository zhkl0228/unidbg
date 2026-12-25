package com.github.unidbg.linux.file;

import com.github.unidbg.file.linux.StatStructure;
import com.github.unidbg.utils.Inspector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * What netd answers at /dev/socket/dnsproxyd, where the libc resolves the names: the DnsProxyListener.cpp of Android 4.4,
 * 6.0 and 16. An answer is a code as text and what the function of the libc returns, whose numbers are big endian.
 */
class DnsProxyDaemon implements LocalSocketIO.SocketHandler {

    private static final Logger log = LoggerFactory.getLogger(DnsProxyDaemon.class);

    private static final int DnsProxyQueryResult = 222;
    private static final int DnsProxyOperationFailed = 401;

    private static final int EAI_NODATA = 7;
    private static final int EAI_SERVICE = 9;

    private final ByteArrayOutputStream baos = new ByteArrayOutputStream(1024);

    private final int sdk;

    DnsProxyDaemon(int sdk) {
        this.sdk = sdk;
    }

    @Override
    public int fstat(StatStructure stat) {
        stat.st_size = 0;
        stat.st_blksize = 0;
        stat.pack();
        return 0;
    }

    @Override
    public byte[] handle(byte[] request) throws IOException {
        baos.write(request);
        byte[] data = baos.toByteArray();
        int endIndex = -1;
        for (int i = 0; i < data.length; i++) {
            if (data[i] == 0) {
                endIndex = i;
                break;
            }
        }
        if (endIndex == -1) {
            return null;
        }
        baos.reset();
        String command = new String(data, 0, endIndex);
        byte[] response = handle(command);
        if (log.isDebugEnabled()) {
            Inspector.inspect(response, command);
        }
        return response;
    }

    private byte[] handle(String command) throws IOException {
        String[] tokens = command.split(" ");
        switch (tokens[0]) {
            case "getaddrinfo":
                return getaddrinfo(tokens);
            case "gethostbyname":
                return gethostbyname(tokens);
            case "gethostbyaddr":
                return gethostbyaddr(tokens);
        }
        throw new UnsupportedOperationException(command);
    }

    /**
     * gethostbyname network name family, where the network is the name of an interface or ^ on Android 4.4 and a number since.
     */
    private byte[] gethostbyname(String[] tokens) throws IOException {
        String name = tokens[2];
        int family = Integer.parseInt(tokens[3]);
        try {
            List<InetAddress> addresses = getAddresses(name, family);
            if (!addresses.isEmpty()) {
                return hostent(name, family, addresses);
            }
        } catch (UnknownHostException e) {
            log.debug("gethostbyname name={}", name, e);
        }
        return hostNotFound();
    }

    /**
     * gethostbyaddr address length family network
     */
    private byte[] gethostbyaddr(String[] tokens) throws IOException {
        InetAddress address = InetAddress.getByName(tokens[1]);
        String name = getHostName(address);
        if (name.equals(address.getHostAddress())) { // it has no name
            return hostNotFound();
        }
        return hostent(name, Integer.parseInt(tokens[3]), Collections.singletonList(address));
    }

    /**
     * The loopback addresses are in /system/etc/hosts of Android. The host may give them another name, as Windows does.
     */
    private String getHostName(InetAddress address) {
        String ip = address.getHostAddress();
        if (ip.equals("127.0.0.1")) {
            return "localhost";
        }
        if (ip.equals("0:0:0:0:0:0:0:1") && sdk >= 23) { // Android 4.4 does not have it
            return "ip6-localhost";
        }
        return address.getCanonicalHostName();
    }

    private static byte[] hostent(String name, int family, List<InetAddress> addresses) throws IOException {
        ByteArrayOutputStream response = new ByteArrayOutputStream();
        DataOutputStream out = begin(response, DnsProxyQueryResult);
        byte[] bytes = name.getBytes(StandardCharsets.UTF_8);
        out.writeInt(bytes.length + 1);
        out.write(bytes);
        out.write(0);
        out.writeInt(0); // the end of h_aliases
        out.writeInt(family); // h_addrtype
        out.writeInt(addresses.get(0).getAddress().length); // h_length
        for (InetAddress address : addresses) {
            out.writeInt(address.getAddress().length);
            out.write(address.getAddress());
        }
        out.writeInt(0); // the end of h_addr_list
        return response.toByteArray();
    }

    private static DataOutputStream begin(ByteArrayOutputStream response, int code) throws IOException {
        DataOutputStream out = new DataOutputStream(response);
        out.write((code + "\0").getBytes(StandardCharsets.UTF_8));
        return out;
    }

    /**
     * The libc makes HOST_NOT_FOUND of it.
     */
    private static byte[] hostNotFound() throws IOException {
        ByteArrayOutputStream response = new ByteArrayOutputStream();
        begin(response, DnsProxyOperationFailed).writeInt(0);
        return response.toByteArray();
    }

    private static List<InetAddress> getAddresses(String name, int family) throws UnknownHostException {
        List<InetAddress> addresses = new ArrayList<>();
        for (InetAddress address : InetAddress.getAllByName(name)) {
            if (family == SocketIO.AF_UNSPEC || family == getFamily(address)) {
                addresses.add(address);
            }
        }
        return addresses;
    }

    private static int getFamily(InetAddress address) {
        return address instanceof Inet6Address ? SocketIO.AF_INET6 : SocketIO.AF_INET;
    }

    /**
     * getaddrinfo name service flags family socktype protocol network, where ^ is a name or a service that is null.
     */
    private byte[] getaddrinfo(String[] tokens) throws IOException {
        String name = tokens[1];
        String service = tokens[2];
        int ai_flags = Integer.parseInt(tokens[3]);
        int ai_family = Integer.parseInt(tokens[4]);
        int ai_socktype = Integer.parseInt(tokens[5]);
        int ai_protocol = Integer.parseInt(tokens[6]);

        int port;
        switch (service) {
            case "^":
                port = 0;
                break;
            case "http":
                port = 80;
                break;
            case "https":
                port = 443;
                break;
            default:
                try {
                    port = Integer.parseInt(service);
                } catch (NumberFormatException e) {
                    log.warn("getaddrinfo fails with EAI_SERVICE, the port of the service is not known: {}", Arrays.toString(tokens));
                    return addrinfoFailed(EAI_SERVICE);
                }
        }

        List<InetAddress> addresses;
        try {
            addresses = getAddresses(name, ai_family);
        } catch (UnknownHostException e) {
            log.debug("getaddrinfo name={}", name, e);
            return addrinfoFailed(EAI_NODATA);
        }
        ByteArrayOutputStream response = new ByteArrayOutputStream();
        DataOutputStream out = begin(response, DnsProxyQueryResult);
        int count = 0;
        // one of each kind of socket that the hints allow, for each address
        for (int[] kind : new int[][]{{SocketIO.SOCK_DGRAM, SocketIO.IPPROTO_UDP}, {SocketIO.SOCK_STREAM, SocketIO.IPPROTO_TCP}, {SocketIO.SOCK_RAW, ai_protocol}}) {
            if ((ai_socktype != 0 && ai_socktype != kind[0]) || (ai_protocol != 0 && ai_protocol != kind[1]) ||
                    (kind[0] == SocketIO.SOCK_RAW && !"^".equals(service))) { // which has no ports
                continue;
            }
            for (InetAddress address : addresses) {
                writeAddrinfo(out, ai_flags, kind[0], kind[1], getSockaddr(address, port));
                count++;
            }
        }
        if (count == 0) {
            return addrinfoFailed(EAI_NODATA);
        }
        out.writeInt(0); // the end
        return response.toByteArray();
    }

    private static byte[] addrinfoFailed(int error) throws IOException {
        ByteArrayOutputStream response = new ByteArrayOutputStream();
        DataOutputStream out = begin(response, DnsProxyOperationFailed);
        out.writeInt(4);
        out.writeInt(Integer.reverseBytes(error));
        return response.toByteArray();
    }

    private static byte[] getSockaddr(InetAddress address, int port) {
        ByteBuffer buffer = ByteBuffer.allocate(address instanceof Inet6Address ? 28 : 16).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putShort((short) getFamily(address));
        buffer.putShort(Short.reverseBytes((short) port));
        if (address instanceof Inet6Address) {
            buffer.putInt(0); // sin6_flowinfo
            buffer.put(address.getAddress());
            buffer.putInt(((Inet6Address) address).getScopeId());
        } else {
            buffer.put(address.getAddress());
        }
        return buffer.array();
    }

    private void writeAddrinfo(DataOutputStream out, int ai_flags, int socktype, int protocol, byte[] sockaddr) throws IOException {
        int[] fields = {ai_flags, sockaddr[0], socktype, protocol, sockaddr.length};
        if (sdk == 19) {
            out.writeInt(32); // sizeof(struct addrinfo), which follows as it is in memory
            for (int field : fields) {
                out.writeInt(Integer.reverseBytes(field));
            }
            out.write(new byte[12]); // ai_canonname, ai_addr and ai_next
        } else if (sdk == 23 || sdk == 36) {
            out.writeInt(1); // one follows
            for (int field : fields) {
                out.writeInt(field);
            }
        } else {
            throw new IllegalStateException("sdk=" + sdk);
        }
        if (sdk == 19) {
            out.writeInt(sockaddr.length);
        }
        out.write(sockaddr);
        out.writeInt(0); // the length of ai_canonname
    }
}
