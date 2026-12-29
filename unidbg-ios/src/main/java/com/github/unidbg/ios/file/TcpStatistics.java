package com.github.unidbg.ios.file;

import com.github.unidbg.ios.DarwinInterface;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;

/**
 * What TCP_INFO and TCP_CONNECTION_INFO tell of a connection. The host does not tell of single packets, so there are as
 * many as calls that sent or received, and none of them got lost.
 */
class TcpStatistics {

    static final int STATE_CLOSED = 0;
    static final int STATE_LISTEN = 1;
    static final int STATE_SYN_SENT = 2;
    static final int STATE_ESTABLISHED = 4;
    static final int STATE_CLOSE_WAIT = 5;
    static final int STATE_FIN_WAIT_2 = 9;

    private static final int OPTIONS = 0x1 | 0x2 | 0x4; // timestamps, selective acknowledgements, scaled windows
    private static final int WINDOW_SCALE = 4;
    private static final int LOOPBACK_SEGMENT_SIZE = 16332;
    private static final int SEGMENT_SIZE = 1448; // of an MTU of 1500, with timestamps
    private static final int SLOW_START_THRESHOLD = 0x3fffc000; // as nothing was lost

    private static final int FLAGS_OFFSET = 244; // since iOS 9, where they begin with those of fast open, more in each version
    private static final int LOCAL_PEER = 1;
    private static final int INTERFACE_CELLULAR = 1 << 1;
    private static final int INTERFACE_WIFI = 1 << 2;
    private static final int INTERFACE_WIFI_INFRASTRUCTURE = 1 << 4; // and not one of devices among themselves, since iOS 11

    private long packetsSent, bytesSent, packetsReceived, bytesReceived;

    void onSent(int size) {
        packetsSent++;
        bytesSent += size;
    }

    void onReceived(int size) {
        packetsReceived++;
        bytesReceived += size;
    }

    /**
     * @return the sequence number before the first byte on this way, the same one for both ends of a connection
     */
    private static int getFirstNumber(InetSocketAddress from, InetSocketAddress to) {
        return Objects.hash(from, to);
    }

    /**
     * @return a <code>struct tcp_info</code>
     * @param networkInterface the one that the connection goes through, null without a connection
     * @param version the major one of the iOS that the kernel is of, each of which added something at the end
     */
    ByteBuffer toStruct(int state, DarwinInterface networkInterface, InetSocketAddress local, InetSocketAddress remote, int window, int version) {
        ByteBuffer buffer = ByteBuffer.allocate(getSize(version)).order(ByteOrder.LITTLE_ENDIAN);
        buffer.put((byte) state);
        if (networkInterface == null) {
            return buffer;
        }
        boolean loopback = isLoopback(networkInterface);
        boolean cellular = networkInterface.getName().startsWith("pdp_ip");
        int segmentSize = getSegmentSize(networkInterface);
        buffer.put((byte) OPTIONS).put((byte) WINDOW_SCALE).put((byte) WINDOW_SCALE);
        buffer.putInt(0); // flags
        buffer.putInt(0); // the time until something is sent again, of which there is nothing
        buffer.putInt(segmentSize).putInt(segmentSize);
        buffer.putInt(0).putInt(0).putInt(0).putInt(0); // round trip times
        buffer.putInt(SLOW_START_THRESHOLD);
        buffer.putInt(window).putInt(window).putInt(window); // of congestion, to receive and to send
        buffer.putInt((int) (getFirstNumber(local, remote) + bytesSent)).putInt((int) (getFirstNumber(remote, local) + bytesReceived));
        buffer.putInt(networkInterface.getIndex());
        buffer.putInt(0); // what is still to be sent
        buffer.putLong(packetsSent).putLong(bytesSent).putLong(0).putLong(0);
        buffer.putLong(packetsReceived).putLong(bytesReceived).putLong(0).putLong(0);
        buffer.putLong(0); // bandwidth, which is not measured
        buffer.putInt(0); // attempts to connect again
        putTraffic(buffer, cellular);
        putTraffic(buffer, !cellular && !loopback);
        if (version >= 9) {
            int flags = loopback ? LOCAL_PEER : cellular ? INTERFACE_CELLULAR : version < 11 ? INTERFACE_WIFI : INTERFACE_WIFI | INTERFACE_WIFI_INFRASTRUCTURE;
            buffer.putInt(FLAGS_OFFSET, flags << (version == 9 ? 14 : version == 10 ? 19 : 20));
        }
        return buffer;
    }

    private static boolean isLoopback(DarwinInterface networkInterface) {
        return (networkInterface.getFlags() & DarwinInterface.IFF_LOOPBACK) != 0;
    }

    private static int getSegmentSize(DarwinInterface networkInterface) {
        return isLoopback(networkInterface) ? LOOPBACK_SEGMENT_SIZE : SEGMENT_SIZE;
    }

    private static final int CONNECTION_INFO_SIZE = 112;
    private static final int UNCONNECTED_SEGMENT_SIZE = 512;
    private static final int FIRST_WINDOW = 10; // segments

    /**
     * @return a <code>struct tcp_connection_info</code>
     */
    ByteBuffer toConnectionInfo(int state, DarwinInterface networkInterface, int window) {
        boolean connected = networkInterface != null;
        int scale = connected ? WINDOW_SCALE : 0, segmentSize = connected ? getSegmentSize(networkInterface) : UNCONNECTED_SEGMENT_SIZE;
        ByteBuffer buffer = ByteBuffer.allocate(CONNECTION_INFO_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        buffer.put((byte) state).put((byte) scale).put((byte) scale).put((byte) 0);
        buffer.putInt(connected ? OPTIONS : 0x2);
        buffer.putInt(0).putInt(0); // flags, the time until something is sent again
        buffer.putInt(segmentSize).putInt(SLOW_START_THRESHOLD).putInt(segmentSize * FIRST_WINDOW);
        buffer.putInt(connected ? window : 0).putInt(0).putInt(connected ? window : 0); // to send, what is still to be sent, to receive
        buffer.putInt(connected ? 1 : 0).putInt(connected ? 1 : 0).putInt(connected ? 0 : 250); // round trip times in ms, and how they vary
        buffer.putInt(0); // fast open
        buffer.putLong(packetsSent).putLong(bytesSent).putLong(0);
        buffer.putLong(packetsReceived).putLong(bytesReceived).putLong(0).putLong(0);
        return buffer;
    }

    private static int getSize(int version) {
        switch (version) {
            case 7:
                return 208;
            case 8:
                return 240;
            case 9:
                return 284;
            default:
                return 292;
        }
    }

    /**
     * What has gone through one kind of interface.
     */
    private void putTraffic(ByteBuffer buffer, boolean used) {
        buffer.putLong(used ? packetsReceived : 0).putLong(used ? bytesReceived : 0).putLong(used ? packetsSent : 0).putLong(used ? bytesSent : 0);
    }

}
