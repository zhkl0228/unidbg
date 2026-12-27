package com.github.unidbg.linux.file;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

/**
 * Builds a message of netlink: a struct nlmsghdr, what depends on its type, and the attributes behind that.
 */
final class RouteMessage {

    static final int HEADER_SIZE = 16;

    /**
     * More than a message takes, without the request that some have.
     */
    private static final int CAPACITY = 1024;
    static final int ATTRIBUTE_HEADER_SIZE = 4;

    /**
     * @return the size with what is left free before the next message or attribute
     */
    static int align(int size) {
        return (size + 3) & -4;
    }

    private final ByteBuffer buffer;

    /**
     * @param sequence that of the request
     * @param port     of the socket that gets it
     */
    RouteMessage(int type, int flags, int sequence, int port) {
        this(type, flags, sequence, port, 0);
    }

    /**
     * @param dataSize how much {@link #putAll(byte[])} gets
     */
    RouteMessage(int type, int flags, int sequence, int port, int dataSize) {
        buffer = ByteBuffer.allocate(CAPACITY + dataSize).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(0); // the size
        buffer.putShort((short) type).putShort((short) flags).putInt(sequence).putInt(port);
    }

    RouteMessage putBytes(int... values) {
        for (int value : values) {
            buffer.put((byte) value);
        }
        return this;
    }

    RouteMessage putShort(int value) {
        buffer.putShort((short) value);
        return this;
    }

    RouteMessage putInts(int... values) {
        for (int value : values) {
            buffer.putInt(value);
        }
        return this;
    }

    RouteMessage putAll(byte[] data) {
        buffer.put(data);
        return this;
    }

    RouteMessage putAttribute(int type, byte[] data) {
        buffer.putShort((short) (ATTRIBUTE_HEADER_SIZE + data.length)).putShort((short) type).put(data);
        buffer.position(align(buffer.position()));
        return this;
    }

    /**
     * @param data null to leave it out
     */
    RouteMessage putOptional(int type, byte[] data) {
        return data == null ? this : putAttribute(type, data);
    }

    RouteMessage putAttribute(int type, String text) {
        return putAttribute(type, (text + '\0').getBytes(StandardCharsets.UTF_8));
    }

    RouteMessage putAttribute(int type, int value) {
        return putAttribute(type, SocketOptions.toBytes(value));
    }

    byte[] toBytes() {
        byte[] message = new byte[buffer.position()];
        buffer.putInt(0, message.length);
        System.arraycopy(buffer.array(), 0, message, 0, message.length);
        return message;
    }

}
