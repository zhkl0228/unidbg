package com.github.unidbg.debugger.ida;

import org.apache.commons.codec.binary.Hex;

import java.nio.ByteBuffer;

/**
 * Unpacks the data of a packet as the IDA SDK unpacks one (memory_deserializer_t); every field must be there, and
 * {@link #finish()} checks that none is left.
 */
class PacketReader {

    private final ByteBuffer buffer;

    PacketReader(byte[] data) {
        this.buffer = ByteBuffer.wrap(data);
    }

    long dd() {
        return Utils.unpack_dd(buffer);
    }

    /**
     * A number the SDK holds in a signed int, such as an event id of -1.
     */
    int sdd() {
        return (int) dd();
    }

    long dq() {
        return Utils.unpack_dq(buffer);
    }

    long ea() {
        return dq() - 1;
    }

    int db() {
        return buffer.get() & 0xff;
    }

    /**
     * Skips a string, up to and with its NUL: the server uses none of those the client sends.
     */
    void skipStr() {
        byte b;
        do {
            b = buffer.get();
        } while (b != 0);
    }

    byte[] bytes(int length) {
        byte[] data = new byte[length];
        buffer.get(data);
        return data;
    }

    void finish() {
        if (buffer.hasRemaining()) {
            byte[] rest = new byte[buffer.remaining()];
            buffer.get(rest);
            throw new IllegalStateException(rest.length + " bytes left after the fields: " + Hex.encodeHexString(rest));
        }
    }

}
