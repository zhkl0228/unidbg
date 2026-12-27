package com.github.unidbg.ios.file;

import com.github.unidbg.ios.DarwinInterface;

import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;

/**
 * What TCP_INFO tells of a connection, in a <code>struct tcp_info</code>. The host does not tell of single packets, so there are as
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

    private static final int SIZE = 208; // of iOS 7.1
    private static final int NEWER_SIZE = 292; // of iOS 12
    private static final int NEWER_FLAGS_OFFSET = 246;
    private static final int LOCAL_PEER = 0x20;
    private static final int INTERFACE_CELLULAR = 0x40;
    private static final int INTERFACE_WIFI = 0x80;
    private static final int INTERFACE_WIFI_INFRASTRUCTURE = 0x200; // and not one of devices among themselves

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
     * @param networkInterface the one that the connection goes through, null without a connection
     * @param newer whether to give what iOS 12 has in addition
     */
    ByteBuffer toStruct(int state, DarwinInterface networkInterface, InetSocketAddress local, InetSocketAddress remote, int window, boolean newer) {
        ByteBuffer buffer = ByteBuffer.allocate(newer ? NEWER_SIZE : SIZE).order(ByteOrder.LITTLE_ENDIAN);
        buffer.put((byte) state);
        if (networkInterface == null) {
            return buffer;
        }
        boolean loopback = (networkInterface.getFlags() & DarwinInterface.IFF_LOOPBACK) != 0;
        boolean cellular = networkInterface.getName().startsWith("pdp_ip");
        int segmentSize = loopback ? LOOPBACK_SEGMENT_SIZE : SEGMENT_SIZE;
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
        if (newer) {
            buffer.putShort(NEWER_FLAGS_OFFSET, (short) (loopback ? LOCAL_PEER : cellular ? INTERFACE_CELLULAR : INTERFACE_WIFI | INTERFACE_WIFI_INFRASTRUCTURE));
        }
        return buffer;
    }

    /**
     * What has gone through one kind of interface.
     */
    private void putTraffic(ByteBuffer buffer, boolean used) {
        buffer.putLong(used ? packetsReceived : 0).putLong(used ? bytesReceived : 0).putLong(used ? packetsSent : 0).putLong(used ? bytesSent : 0);
    }

}
