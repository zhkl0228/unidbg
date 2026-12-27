package com.github.unidbg.linux.file;

import java.net.Inet4Address;
import java.nio.ByteBuffer;

public class NetworkIF {

    public final int index;
    public final String ifName;
    public final Inet4Address ipv4;
    public final Inet4Address broadcast;
    /**
     * The 6 bytes of the MAC address, null when an app gets none, which is so on a device since Android 6.
     */
    public final byte[] hwAddr;

    public NetworkIF(int index, String ifName, Inet4Address ipv4) {
        this(index, ifName, ipv4, null);
    }

    public NetworkIF(int index, String ifName, Inet4Address ipv4, Inet4Address broadcast) {
        this(index, ifName, ipv4, broadcast, null);
    }

    /**
     * How many bits of the address are that of the network.
     */
    public final int prefixLength;

    public NetworkIF(int index, String ifName, Inet4Address ipv4, Inet4Address broadcast, byte[] hwAddr) {
        this(index, ifName, ipv4, broadcast, hwAddr, isLoopback(getIfName(ifName)) ? 8 : 24);
    }

    public NetworkIF(int index, String ifName, Inet4Address ipv4, Inet4Address broadcast, byte[] hwAddr, int prefixLength) {
        this.index = index;
        this.ifName = getIfName(ifName);
        this.ipv4 = ipv4;
        this.broadcast = broadcast;
        this.hwAddr = hwAddr;
        this.prefixLength = prefixLength;
    }

    private static String getIfName(String ifName) {
        if ("lo0".equals(ifName)) {
            return "lo";
        }
        if ("en0".equals(ifName)) {
            return "wlan0";
        }
        return ifName;
    }

    public boolean isLoopback() {
        return isLoopback(ifName);
    }

    private static boolean isLoopback(String ifName) {
        return ifName.startsWith("lo");
    }

    static final int QUEUE_LENGTH = 1000;

    int getMtu() {
        return isLoopback() ? 65536 : 1500;
    }

    /**
     * @return what SIOCGIFFLAGS gives
     */
    int getFlags() {
        int flags = SocketIO.IFF_UP | SocketIO.IFF_RUNNING;
        if (isLoopback()) {
            return flags | SocketIO.IFF_LOOPBACK;
        }
        return broadcast == null ? flags : flags | SocketIO.IFF_BROADCAST | SocketIO.IFF_MULTICAST;
    }

    byte[] getNetmask() {
        return ByteBuffer.allocate(4).putInt(prefixLength == 0 ? 0 : -1 << 32 - prefixLength).array();
    }

    @Override
    public String toString() {
        return ifName;
    }
}
