package com.github.unidbg.linux.file;

import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HashMap;
import java.util.Map;

/**
 * The options of a socket that are a number, as Linux has them.
 */
final class SocketOptions {

    static final int IPPROTO_IPV6 = 41;

    private static final int IP_MULTICAST_TTL = 33;
    private static final int IP_MULTICAST_LOOP = 34;
    private static final int IPV6_MULTICAST_HOPS = 18;
    private static final int IPV6_MULTICAST_LOOP = 19;

    private static final class Option {
        final boolean flag;
        final int refusal; // the errno of setsockopt, 0 when the option can be set
        int value;

        Option(boolean flag, int refusal, int value) {
            this.flag = flag;
            this.refusal = refusal;
            this.value = value;
        }
    }

    private final int domain;
    private final int type;
    private final Map<Long, Option> options = new HashMap<>();

    /**
     * @param protocol what SO_PROTOCOL gives
     */
    SocketOptions(int domain, int type, int protocol) {
        this.domain = domain;
        this.type = type;
        boolean internet = domain == SocketIO.AF_INET || domain == SocketIO.AF_INET6;
        boolean tcp = internet && type == SocketIO.SOCK_STREAM;

        addFixed(SocketIO.SOL_SOCKET, 3, type); // SO_TYPE
        addFixed(SocketIO.SOL_SOCKET, 4, 0); // SO_ERROR, for which there is more to do to get it
        addFixed(SocketIO.SOL_SOCKET, 17, 0); // SO_PEERCRED, so too
        addFixed(SocketIO.SOL_SOCKET, 30, 0); // SO_ACCEPTCONN, so too
        addFixed(SocketIO.SOL_SOCKET, 19, 1); // SO_SNDLOWAT
        addFixed(SocketIO.SOL_SOCKET, 38, protocol); // SO_PROTOCOL
        addFixed(SocketIO.SOL_SOCKET, 39, domain); // SO_DOMAIN
        addRefused(SocketIO.SOL_SOCKET, 1, UnixEmulator.EACCES); // SO_DEBUG
        addRefused(SocketIO.SOL_SOCKET, 36, UnixEmulator.EPERM); // SO_MARK
        // SO_REUSEADDR, SO_DONTROUTE, SO_BROADCAST, SO_KEEPALIVE, SO_OOBINLINE, SO_NO_CHECK, SO_TIMESTAMP
        addFlags(SocketIO.SOL_SOCKET, 2, 5, 6, 9, 10, 11, 29);
        addNumber(SocketIO.SOL_SOCKET, SocketIO.SO_SNDBUF, tcp ? 16384 : SocketBuffer.DEFAULT_SIZE);
        addNumber(SocketIO.SOL_SOCKET, SocketIO.SO_RCVBUF, tcp ? 131072 : SocketBuffer.DEFAULT_SIZE);
        addNumber(SocketIO.SOL_SOCKET, 12, 0); // SO_PRIORITY
        addNumber(SocketIO.SOL_SOCKET, 18, 1); // SO_RCVLOWAT
        if (!internet) {
            addRefused(SocketIO.SOL_SOCKET, 15, UnixEmulator.EOPNOTSUPP); // SO_REUSEPORT
            addFlags(SocketIO.SOL_SOCKET, SocketIO.SO_PASSCRED);
            return;
        }
        addFlags(SocketIO.SOL_SOCKET, 15);

        // IP_RECVOPTS, IP_PKTINFO, IP_RECVERR, IP_RECVTTL, IP_RECVTOS, IP_FREEBIND
        addFlags(SocketIO.IPPROTO_IP, 6, 8, 11, 12, 13, 15);
        addNumber(SocketIO.IPPROTO_IP, 1, 0); // IP_TOS
        addNumber(SocketIO.IPPROTO_IP, 2, 64); // IP_TTL
        addNumber(SocketIO.IPPROTO_IP, 10, 1); // IP_MTU_DISCOVER
        addNumber(SocketIO.IPPROTO_IP, IP_MULTICAST_TTL, 1);
        add(SocketIO.IPPROTO_IP, IP_MULTICAST_LOOP, new Option(true, 0, 1));
        if (domain == SocketIO.AF_INET6) {
            // IPV6_RECVERR, IPV6_V6ONLY, IPV6_RECVPKTINFO, IPV6_RECVHOPLIMIT, IPV6_RECVTCLASS
            addFlags(IPPROTO_IPV6, 25, 26, 49, 51, 66);
            addNumber(IPPROTO_IPV6, 16, 64); // IPV6_UNICAST_HOPS
            addNumber(IPPROTO_IPV6, IPV6_MULTICAST_HOPS, 1);
            add(IPPROTO_IPV6, IPV6_MULTICAST_LOOP, new Option(true, 0, 1));
            addNumber(IPPROTO_IPV6, 23, 1); // IPV6_MTU_DISCOVER
            addNumber(IPPROTO_IPV6, 67, 0); // IPV6_TCLASS
        }
        if (tcp) {
            addFlags(SocketIO.IPPROTO_TCP, SocketIO.TCP_NODELAY, 3); // and TCP_CORK
            addNumber(SocketIO.IPPROTO_TCP, 2, 536); // TCP_MAXSEG
            addNumber(SocketIO.IPPROTO_TCP, 4, 7200); // TCP_KEEPIDLE
            addNumber(SocketIO.IPPROTO_TCP, 5, 75); // TCP_KEEPINTVL
            addNumber(SocketIO.IPPROTO_TCP, 6, 9); // TCP_KEEPCNT
            addNumber(SocketIO.IPPROTO_TCP, 7, 6); // TCP_SYNCNT
            addNumber(SocketIO.IPPROTO_TCP, 8, 60); // TCP_LINGER2
            addNumber(SocketIO.IPPROTO_TCP, 10, 0); // TCP_WINDOW_CLAMP
            addNumber(SocketIO.IPPROTO_TCP, 12, 1); // TCP_QUICKACK
            addNumber(SocketIO.IPPROTO_TCP, 18, 0); // TCP_USER_TIMEOUT
            addNumber(SocketIO.IPPROTO_TCP, 23, 0); // TCP_FASTOPEN
            addNumber(SocketIO.IPPROTO_TCP, 30, 0); // TCP_FASTOPEN_CONNECT
        } else {
            addFlags(SocketIO.IPPROTO_UDP, 1); // UDP_CORK, the only one that the class of the socket gets
        }
    }

    /**
     * Gives a socket that a listening one accepts the options of that.
     */
    void inherit(SocketOptions listener) {
        listener.options.forEach((key, option) -> {
            if (key != PRIORITY && key != FAST_OPEN) {
                options.get(key).value = option.value;
            }
        });
    }

    void inherit(SocketOptions listener, int level, int option) {
        long key = getKey(level, option);
        options.get(key).value = listener.options.get(key).value;
    }

    private static final long PRIORITY = getKey(SocketIO.SOL_SOCKET, 12);
    private static final long FAST_OPEN = getKey(SocketIO.IPPROTO_TCP, 23);

    private static long getKey(int level, int option) {
        return (long) level << 32 | option;
    }

    private void add(int level, int option, Option added) {
        options.put(getKey(level, option), added);
    }

    private void addFlags(int level, int... flags) {
        for (int flag : flags) {
            add(level, flag, new Option(true, 0, 0));
        }
    }

    private void addNumber(int level, int option, int value) {
        add(level, option, new Option(false, 0, value));
    }

    private void addFixed(int level, int option, int value) {
        add(level, option, new Option(false, UnixEmulator.ENOPROTOOPT, value));
    }

    private void addRefused(int level, int option, int errno) {
        add(level, option, new Option(true, errno, 0));
    }

    /**
     * @return null for an option that is not one of them
     */
    byte[] get(int level, int option) {
        Option found = options.get(getKey(level, option));
        return found == null ? null : toBytes(found.value);
    }

    boolean isSet(int level, int option) {
        return getValue(level, option) != 0;
    }

    int getValue(int level, int option) {
        return options.get(getKey(level, option)).value;
    }

    static byte[] toBytes(int... values) {
        ByteBuffer buffer = ByteBuffer.allocate(values.length * 4).order(ByteOrder.LITTLE_ENDIAN);
        for (int value : values) {
            buffer.putInt(value);
        }
        return buffer.array();
    }

    /**
     * @return 0, a negative errno, or null for an option that is not one of them
     */
    Integer set(int level, int option, Pointer value, int size) {
        Option found = options.get(getKey(level, option));
        if (found == null) {
            return null;
        }
        if (found.refusal != 0) {
            return -found.refusal;
        }
        boolean isByte = level == SocketIO.IPPROTO_IP && size > 0 && size < 4;
        if (size < 4 && !isByte) {
            return -UnixEmulator.EINVAL;
        }
        int number = isByte ? value.getByte(0) & 0xff : value.getInt(0);
        if (isMulticastHops(level, option)) {
            if (number < -1 || number > 255) {
                return -UnixEmulator.EINVAL;
            }
            number = number == -1 ? 1 : number;
        }
        found.value = found.flag ? number == 0 ? 0 : 1 : toKept(level, option, number);
        return 0;
    }

    static boolean isMulticastHops(int level, int option) {
        return level == SocketIO.IPPROTO_IP && option == IP_MULTICAST_TTL || level == IPPROTO_IPV6 && option == IPV6_MULTICAST_HOPS;
    }

    static boolean isMulticastLoop(int level, int option) {
        return level == SocketIO.IPPROTO_IP && option == IP_MULTICAST_LOOP || level == IPPROTO_IPV6 && option == IPV6_MULTICAST_LOOP;
    }

    /**
     * Of the size of a buffer Linux keeps the double.
     */
    private static int toKept(int level, int option, int number) {
        if (level == SocketIO.SOL_SOCKET && option == SocketIO.SO_SNDBUF) {
            return SocketBuffer.toKept(number, SocketBuffer.MIN_SIZE);
        }
        if (level == SocketIO.SOL_SOCKET && option == SocketIO.SO_RCVBUF) {
            return SocketBuffer.toKept(number, SocketBuffer.MIN_SIZE / 2);
        }
        return number;
    }

    /**
     * @param set for setsockopt, false for getsockopt
     * @return the errno for a level that the socket has nothing of, or 0
     */
    int getLevelError(int level, boolean set) {
        if (level == SocketIO.SOL_SOCKET) {
            return 0;
        }
        if (domain == SocketIO.AF_LOCAL) {
            return UnixEmulator.EOPNOTSUPP;
        }
        if (domain == SocketIO.AF_NETLINK) {
            return level == SOL_NETLINK ? 0 : UnixEmulator.ENOPROTOOPT;
        }
        boolean known = level == SocketIO.IPPROTO_IP || level == IPPROTO_IPV6 && domain == SocketIO.AF_INET6 ||
                level == (type == SocketIO.SOCK_STREAM ? SocketIO.IPPROTO_TCP : SocketIO.IPPROTO_UDP);
        if (known) {
            return 0;
        }
        return set || domain == SocketIO.AF_INET6 ? UnixEmulator.ENOPROTOOPT : UnixEmulator.EOPNOTSUPP;
    }

    private static final int SOL_NETLINK = 270;

}
