package com.github.unidbg.ios.firmware;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Decompresses LZBITMAP, which files of the system are packed with since iOS 16. A bitmap tells for each of eight bytes whether it
 * is one of the literals, or the same as the one at a distance before it, which stays until another one is given. The format is that
 * of libzbitmap by Ernesto A. Fernández.
 */
final class Lzbitmap {

    private static final int SIGNATURE = 0x094d425a; // ZBM and 9
    private static final int HEADER_SIZE = 6; // of a chunk that is not packed: its size, and that of its content
    private static final int PACKED_HEADER_SIZE = HEADER_SIZE + 9;

    private static final int FIRST_COMMON_BITMAP = 3;
    private static final int COMMON_BITMAPS_SIZE = 17; // at the end of a chunk
    private static final int REPEATED = 15;

    private final ByteBuffer in;
    private final byte[] out;
    private int written;

    private Lzbitmap(ByteBuffer in, int size) {
        this.in = in;
        this.out = new byte[size];
    }

    /**
     * @param size of the content
     */
    static byte[] decode(byte[] data, int offset, int length, int size) throws IOException {
        Lzbitmap decoder = new Lzbitmap(ByteBuffer.wrap(data, offset, length).slice().order(ByteOrder.LITTLE_ENDIAN), size);
        decoder.decode();
        return decoder.out;
    }

    private void decode() throws IOException {
        if (in.getInt(0) != SIGNATURE) {
            throw new IOException("LZBITMAP with the signature 0x" + Integer.toHexString(in.getInt(0)));
        }
        int chunk = 4;
        for (int size = getSize(chunk + 3); size != 0; size = getSize(chunk + 3)) {
            int length = getSize(chunk);
            if (length == HEADER_SIZE + size) {
                in.position(chunk + HEADER_SIZE);
                in.get(out, written, size);
                written += size;
            } else {
                decodeChunk(chunk, length, size);
            }
            chunk += length;
        }
        if (written != out.length) { // what is behind the last chunk has no meaning
            throw new IOException("LZBITMAP has " + written + " of " + out.length + " bytes");
        }
    }

    /**
     * @return a number of three bytes
     */
    private int getSize(int offset) {
        return in.getShort(offset) & 0xffff | (in.get(offset + 2) & 0xff) << 16;
    }

    private int getNibble(int index) {
        return in.get(index / 2) >> index % 2 * 4 & 0xf;
    }

    private void decodeChunk(int start, int length, int size) throws IOException {
        int literals = start + PACKED_HEADER_SIZE;
        int distances = start + getSize(start + 6);
        int bitmaps = start + getSize(start + 9);
        int kinds = (start + getSize(start + 12)) * 2; // of the bitmaps, in nibbles
        int commonBitmaps = start + length - COMMON_BITMAPS_SIZE;

        int distance = 8;
        int end = written + size;
        while (written < end) {
            int kind = getNibble(kinds++);
            int count = 1;
            if (end - written > 8 && getNibble(kinds) == REPEATED) {
                kinds++;
                count = 4;
                int more;
                do {
                    more = getNibble(kinds++);
                    count += more;
                } while (more == REPEATED);
            }
            if (kind == REPEATED) {
                throw new IOException("LZBITMAP repeats nothing at " + written);
            }
            for (; count > 0; count--) {
                int bitmap;
                int distanceSize; // 0 when it is the one before
                if (kind < FIRST_COMMON_BITMAP) {
                    bitmap = in.get(bitmaps++);
                    distanceSize = kind;
                } else {
                    int bit = (kind - FIRST_COMMON_BITMAP) * 10;
                    bitmap = in.getShort(commonBitmaps + bit / 8) >> bit % 8;
                    distanceSize = bitmap >> 8 & 3;
                }
                if (distanceSize == 1) {
                    distance = in.get(distances) & 0xff;
                } else if (distanceSize == 2) {
                    distance = in.getShort(distances) & 0xffff;
                }
                distances += distanceSize;
                for (int i = 0; i < 8 && written < end; i++) {
                    out[written] = (bitmap >> i & 1) != 0 ? in.get(literals++) : out[written - distance];
                    written++;
                }
            }
        }
    }

}
