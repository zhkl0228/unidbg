package com.github.unidbg.debugger.ida;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Packs the data of a packet as the IDA SDK packs a bytevec_t (pro.h): numbers in the compact form of pack_dd, and
 * addresses as pack_ea64 does, plus one, so that BADADDR packs as 0.
 */
class PacketWriter {

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();

    PacketWriter dd(long value) {
        byte[] data = Utils.pack_dd(value);
        out.write(data, 0, data.length);
        return this;
    }

    PacketWriter dq(long value) {
        return dd(value).dd(value >>> 32);
    }

    PacketWriter ea(long ea) {
        return dq(ea + 1);
    }

    PacketWriter db(int value) {
        out.write(value);
        return this;
    }

    PacketWriter str(String str) {
        byte[] data = str.getBytes(StandardCharsets.UTF_8);
        out.write(data, 0, data.length);
        out.write(0);
        return this;
    }

    PacketWriter bytes(byte[] data) {
        out.write(data, 0, data.length);
        return this;
    }

    byte[] toByteArray() {
        return out.toByteArray();
    }

}
