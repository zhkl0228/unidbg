package com.github.unidbg.linux.file;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The names of the sockets that are neither of the internet nor in the file system. The abstract names of local sockets start
 * with a zero, and each type of socket has its own. Those of netlink have a number.
 */
public final class SocketNames {

    private final Map<List<?>, LocalSocket> localSockets = new HashMap<>();
    private int lastName;

    private static List<?> getKey(int type, byte[] name) {
        return Arrays.asList(type, ByteBuffer.wrap(name));
    }

    /**
     * @return false when another socket has the name
     */
    boolean add(int type, byte[] name, LocalSocket socket) {
        return localSockets.putIfAbsent(getKey(type, name), socket) == null;
    }

    /**
     * @return null when no socket has the name
     */
    LocalSocket find(int type, byte[] name) {
        return localSockets.get(getKey(type, name));
    }

    /**
     * Does nothing when the socket has the name from another one, that it was accepted by.
     */
    void remove(int type, byte[] name, LocalSocket socket) {
        localSockets.remove(getKey(type, name), socket);
    }

    /**
     * Gives the socket a name that no other has.
     */
    byte[] addAny(int type, LocalSocket socket) {
        byte[] name;
        do {
            name = String.format("\0%05x", ++lastName).getBytes();
        } while (!add(type, name, socket));
        return name;
    }

    private final Set<Integer> ports = new HashSet<>();
    private int lastPort = -4096;

    /**
     * @return false when another socket of netlink has the number
     */
    boolean addPort(int port) {
        return ports.add(port);
    }

    /**
     * @return the id of the process for the first socket, and then a negative number
     */
    int addAnyPort(int pid) {
        int port = pid;
        while (!addPort(port)) {
            port = --lastPort;
        }
        return port;
    }

    void removePort(int port) {
        ports.remove(port);
    }

}
