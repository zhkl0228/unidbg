package com.github.unidbg.ios.file;

import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.unix.file.DataQueue;
import com.github.unidbg.unix.file.UdpChannel;
import com.github.unidbg.utils.Inspector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.function.IntSupplier;

/**
 * What mDNSResponder answers at /var/run/mDNSResponder, where the libraries resolve the names of hosts: its dnssd_ipc.h
 * and uds_daemon.c. The host resolves them. The numbers are big endian.
 */
final class NameService {

    private static final Logger log = LoggerFactory.getLogger(NameService.class);

    private static final int VERSION = 1;
    private static final int HEADER_SIZE = 28; // struct ipc_msg_hdr
    private static final int IPC_FLAGS_TRAILING_TLVS = 2; // attributes follow, each with its type and its size in front

    private static final int IPC_TLV_TYPE_SERVICE_ATTR_AAAA_POLICY = 3;
    private static final int IPC_TLV_TYPE_SERVICE_ATTR_FAILOVER_POLICY = 4;
    private static final int IPC_TLV_TYPE_SERVICE_ATTR_VALIDATION_POLICY = 6;
    private static final int kDNSServiceAAAAPolicyNone = 0;
    private static final int kDNSServiceFailoverPolicyAllow = 1; // from servers with an encrypted connection to others
    private static final int kDNSServiceValidationPolicyNone = 0;

    private static final int connection_request = 1;
    private static final int query_request = 8;
    private static final int addrinfo_request = 15;
    private static final int cancel_request = 63;
    private static final int query_reply_op = 68;
    private static final int addrinfo_reply_op = 72;

    private static final int kDNSServiceFlagsMoreComing = 0x1;
    private static final int kDNSServiceFlagsAdd = 0x2;
    private static final int kDNSServiceFlagsReturnIntermediates = 0x1000;
    private static final int kDNSServiceFlagsShareConnection = 0x4000;
    private static final int kDNSServiceFlagsSuppressUnusable = 0x8000;
    private static final int kDNSServiceFlagsTimeout = 0x10000;
    private static final int kDNSServiceFlagsPrivateFour = 0x40000000; // of libnetwork, that it knows the path already: the daemon of iOS 12 does not look at it
    private static final int kDNSServiceFlagsAllowExpiredAnswers = 0x80000000; // which a cache may have
    private static final int KNOWN_FLAGS = kDNSServiceFlagsReturnIntermediates | kDNSServiceFlagsShareConnection |
            kDNSServiceFlagsSuppressUnusable | kDNSServiceFlagsTimeout | kDNSServiceFlagsPrivateFour | kDNSServiceFlagsAllowExpiredAnswers;

    private static final int kDNSServiceProtocol_IPv4 = 1;
    private static final int kDNSServiceProtocol_IPv6 = 2;

    private static final int kDNSServiceErr_NoSuchRecord = -65554;
    private static final int kDNSServiceErr_Timeout = -65568;

    private static final int TYPE_A = 1;
    private static final int TYPE_PTR = 12;
    private static final int TYPE_AAAA = 28;
    private static final int CLASS_IN = 1;

    private static final int TTL = 60; // Java does not tell for how long an answer holds
    private static final byte[] NO_DATA = new byte[0];

    private final LocalSocket connection; // the end of the service
    private final IntSupplier primaryInterface;
    private boolean shared; // for several requests, each with another socket for the result
    private LocalSocket resultSocket;

    /**
     * @param primaryInterface the index of the one with the servers that the host asks
     */
    NameService(LocalSocket connection, IntSupplier primaryInterface) {
        this.connection = connection;
        this.primaryInterface = primaryInterface;
    }

    /**
     * Takes the socket that the guest sends along with a request, for whether it was understood.
     */
    void onFiles(List<DarwinFileIO> files) {
        if (files.size() != 1) {
            throw new UnsupportedOperationException("mDNSResponder gets files=" + files);
        }
        resultSocket = (LocalSocket) files.get(0);
    }

    /**
     * Answers the requests that are there with all of their data.
     */
    void onInput(DataQueue input) {
        while (input.available() >= HEADER_SIZE) {
            int size = HEADER_SIZE + ByteBuffer.wrap(input.read(HEADER_SIZE, true)).getInt(4);
            if (input.available() < size) {
                return;
            }
            byte[] request = input.read(size, false);
            if (log.isDebugEnabled()) {
                log.debug(Inspector.inspectString(request, "request " + connection));
            }
            handle(ByteBuffer.wrap(request));
        }
    }

    private void handle(ByteBuffer request) {
        int version = request.getInt();
        request.getInt(); // the size of the data
        int ipcFlags = request.getInt();
        int op = request.getInt();
        long context = request.getLong();
        request.getInt(); // only for the records that a client registers
        if (version != VERSION || (ipcFlags & ~IPC_FLAGS_TRAILING_TLVS) != 0) {
            throw unknown(request);
        }
        switch (op) {
            case connection_request:
                shared = true;
                sendResult(connection);
                break;
            case query_request:
            case addrinfo_request:
                resolve(request, op, context, ipcFlags == IPC_FLAGS_TRAILING_TLVS);
                break;
            case cancel_request:
                break; // everything was answered already
            default:
                throw unknown(request);
        }
    }

    private static UnsupportedOperationException unknown(ByteBuffer request) {
        return new UnsupportedOperationException(Inspector.inspectString(request.array(), "Unknown request for mDNSResponder"));
    }

    private static void sendResult(LocalSocket socket) {
        socket.write(new byte[4], false); // kDNSServiceErr_NoError
    }

    /**
     * @param withAttributes whether some follow at its end, as in macOS 27
     */
    private void resolve(ByteBuffer request, int op, long context, boolean withAttributes) {
        if (shared && request.get() != 0) { // where the path of a socket for the result was, before it was sent along
            throw unknown(request);
        }
        int flags = request.getInt();
        int interfaceIndex = request.getInt(); // that of the primary one when iOS 9 looks for NAT64 with ipv4only.arpa
        if ((flags & ~KNOWN_FLAGS) != 0 || interfaceIndex != 0 && interfaceIndex != primaryInterface.getAsInt()) {
            throw unknown(request);
        }
        String name;
        int[] types;
        if (op == query_request) {
            name = readString(request);
            types = new int[]{request.getShort()};
            if (request.getShort() != CLASS_IN) {
                throw unknown(request);
            }
        } else {
            int protocols = request.getInt();
            name = readString(request);
            if (protocols == 0) {
                protocols = kDNSServiceProtocol_IPv4 | kDNSServiceProtocol_IPv6;
                flags |= kDNSServiceFlagsSuppressUnusable;
            }
            switch (protocols) {
                case kDNSServiceProtocol_IPv4:
                    types = new int[]{TYPE_A};
                    break;
                case kDNSServiceProtocol_IPv6:
                    types = new int[]{TYPE_AAAA};
                    break;
                case kDNSServiceProtocol_IPv4 | kDNSServiceProtocol_IPv6:
                    types = new int[]{TYPE_AAAA, TYPE_A};
                    break;
                default:
                    throw unknown(request);
            }
        }
        if (withAttributes) {
            checkAttributes(request);
        }
        List<Record> records = new ArrayList<>();
        for (int type : types) {
            List<byte[]> found = find(request, name, type, (flags & kDNSServiceFlagsSuppressUnusable) != 0);
            for (byte[] data : found) {
                records.add(new Record(type, data, 0));
            }
            if (found.isEmpty() && (flags & kDNSServiceFlagsReturnIntermediates) != 0) {
                records.add(new Record(type, NO_DATA, kDNSServiceErr_NoSuchRecord));
            }
        }
        if (records.isEmpty() && (flags & kDNSServiceFlagsTimeout) != 0) { // which a device tells after 30 seconds
            for (int type : types) {
                records.add(new Record(type, NO_DATA, kDNSServiceErr_Timeout));
            }
        }
        sendResult(shared ? resultSocket : connection);
        for (int i = 0; i < records.size(); i++) {
            int replyFlags = i < records.size() - 1 ? kDNSServiceFlagsAdd | kDNSServiceFlagsMoreComing : kDNSServiceFlagsAdd;
            reply(op == query_request ? query_reply_op : addrinfo_reply_op, context, replyFlags, name, records.get(i));
        }
    }

    /**
     * None of them changes the answer with the values that are known.
     */
    private static void checkAttributes(ByteBuffer request) {
        while (request.hasRemaining()) {
            int type = request.getShort(), size = request.getShort();
            if (size != 4 || request.getInt() != getKnownValue(request, type)) {
                throw unknown(request);
            }
        }
    }

    private static int getKnownValue(ByteBuffer request, int type) {
        switch (type) {
            case IPC_TLV_TYPE_SERVICE_ATTR_AAAA_POLICY:
                return kDNSServiceAAAAPolicyNone;
            case IPC_TLV_TYPE_SERVICE_ATTR_FAILOVER_POLICY:
                return kDNSServiceFailoverPolicyAllow;
            case IPC_TLV_TYPE_SERVICE_ATTR_VALIDATION_POLICY:
                return kDNSServiceValidationPolicyNone;
            default:
                throw unknown(request);
        }
    }

    private static String readString(ByteBuffer request) {
        int start = request.position();
        int length = 0;
        while (request.get() != 0) {
            length++;
        }
        return new String(request.array(), start, length, StandardCharsets.UTF_8);
    }

    private static class Record {
        private final int type;
        private final byte[] data;
        private final int error;

        private Record(int type, byte[] data, int error) {
            this.type = type;
            this.data = data;
            this.error = error;
        }
    }

    /**
     * @param onlyUsable leaves out the addresses that the host has no way to
     * @return the data of each record, none when there is no such name
     */
    private static List<byte[]> find(ByteBuffer request, String name, int type, boolean onlyUsable) {
        List<byte[]> found = new ArrayList<>();
        try {
            switch (type) {
                case TYPE_A:
                case TYPE_AAAA:
                    for (InetAddress address : InetAddress.getAllByName(name)) {
                        if (address instanceof Inet6Address == (type == TYPE_AAAA) && (!onlyUsable || UdpChannel.getSource(address) != null)) {
                            found.add(address.getAddress());
                        }
                    }
                    break;
                case TYPE_PTR:
                    InetAddress address = InetAddress.getByAddress(parseReverseName(request, name));
                    String hostName = address.isLoopbackAddress() ? "localhost" : address.getCanonicalHostName(); // the host may have another name for itself
                    if (!hostName.equals(address.getHostAddress())) {
                        found.add(encodeName(hostName));
                    }
                    break;
                default:
                    throw unknown(request);
            }
        } catch (UnknownHostException e) {
            log.debug("find name={}, type={}", name, type, e);
        }
        return found;
    }

    /**
     * @param name such as 4.3.2.1.in-addr.arpa for 1.2.3.4
     */
    private static byte[] parseReverseName(ByteBuffer request, String name) {
        String[] labels = name.split("\\.");
        switch (labels[labels.length - 2]) {
            case "in-addr":
                byte[] ipv4 = new byte[4];
                for (int i = 0; i < ipv4.length; i++) {
                    ipv4[i] = (byte) Integer.parseInt(labels[3 - i]);
                }
                return ipv4;
            case "ip6": // with a label for each hexadecimal digit
                byte[] ipv6 = new byte[16];
                for (int i = 0; i < ipv6.length; i++) {
                    ipv6[i] = (byte) Integer.parseInt(labels[31 - i * 2] + labels[30 - i * 2], 16);
                }
                return ipv6;
            default:
                throw unknown(request);
        }
    }

    /**
     * @return as a DNS packet has it: each label behind its size
     */
    private static byte[] encodeName(String name) {
        ByteBuffer buffer = ByteBuffer.allocate(256);
        for (String label : name.split("\\.")) {
            byte[] bytes = label.getBytes(StandardCharsets.UTF_8);
            buffer.put((byte) bytes.length).put(bytes);
        }
        buffer.put((byte) 0);
        byte[] data = new byte[buffer.position()];
        System.arraycopy(buffer.array(), 0, data, 0, data.length);
        return data;
    }

    private void reply(int op, long context, int flags, String name, Record record) {
        byte[] fullName = (name.endsWith(".") ? name : name + ".").getBytes(StandardCharsets.UTF_8);
        int size = 12 + fullName.length + 1 + 6 + record.data.length + 4;
        ByteBuffer reply = ByteBuffer.allocate(HEADER_SIZE + size);
        reply.putInt(VERSION).putInt(size).putInt(0).putInt(op).putLong(context).putInt(0);
        reply.putInt(flags).putInt(0).putInt(record.error); // from any interface
        reply.put(fullName).put((byte) 0);
        reply.putShort((short) record.type).putShort((short) CLASS_IN).putShort((short) record.data.length).put(record.data);
        reply.putInt(TTL);
        if (log.isDebugEnabled()) {
            log.debug(Inspector.inspectString(reply.array(), "reply " + connection));
        }
        connection.write(reply.array(), false);
    }

}
