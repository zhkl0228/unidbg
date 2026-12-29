package com.github.unidbg.firmware;

import org.apache.commons.codec.binary.Hex;

import java.io.IOException;
import java.util.Arrays;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;

public final class Packed {

    private Packed() {
    }

    /**
     * @param size what it has unpacked
     * @param raw  without the header of zlib, as in a ZIP file
     */
    public static byte[] inflate(byte[] data, int offset, int length, int size, boolean raw) throws IOException {
        Inflater inflater = new Inflater(raw);
        try {
            inflater.setInput(data, offset, length);
            byte[] unpacked = new byte[size];
            int count = 0;
            while (count < size) {
                int read = inflater.inflate(unpacked, count, size - count);
                if (read == 0) {
                    throw new IOException("Only " + count + " of " + size + " bytes are in " + length + " packed ones");
                }
                count += read;
            }
            return unpacked;
        } catch (DataFormatException e) {
            throw new IOException("Unpack " + length + " bytes to " + size + ": " + Hex.encodeHexString(Arrays.copyOfRange(data, offset, offset + Math.min(length, 32))), e);
        } finally {
            inflater.end();
        }
    }

}
