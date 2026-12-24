package com.github.unidbg.linux.file;

import java.net.Inet4Address;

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

    public NetworkIF(int index, String ifName, Inet4Address ipv4, Inet4Address broadcast, byte[] hwAddr) {
        this.index = index;
        this.ifName = getIfName(ifName);
        this.ipv4 = ipv4;
        this.broadcast = broadcast;
        this.hwAddr = hwAddr;
    }

    private String getIfName(String ifName) {
        if ("lo0".equals(ifName)) {
            return "lo";
        }
        if ("en0".equals(ifName)) {
            return "wlan0";
        }
        return ifName;
    }

    public boolean isLoopback() {
        return ifName.startsWith("lo");
    }

    @Override
    public String toString() {
        return ifName;
    }
}
