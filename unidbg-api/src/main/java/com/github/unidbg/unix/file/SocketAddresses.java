package com.github.unidbg.unix.file;

import java.net.InetAddress;

/**
 * Java has one class for the addresses of each family, whatever the family of the socket is.
 */
public final class SocketAddresses {

    private SocketAddresses() {
    }

    /**
     * @param ipv6 the family of the socket
     * @return the address as a socket of that family has it, of 4 or 16 bytes
     */
    public static byte[] getIp(InetAddress address, boolean ipv6) {
        byte[] ip = address.getAddress();
        if (address.isAnyLocalAddress()) {
            return new byte[ipv6 ? 16 : 4];
        }
        if (ipv6 && ip.length == 4) { // ::ffff:a.b.c.d
            byte[] mapped = new byte[16];
            mapped[10] = mapped[11] = (byte) 0xff;
            System.arraycopy(ip, 0, mapped, 12, 4);
            return mapped;
        }
        return ip;
    }

}
