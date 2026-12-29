package com.github.unidbg.ios.firmware;

import java.io.IOException;
import java.util.Arrays;

/**
 * Unpacks bzip2, which Java has nothing for. Its data are blocks of up to 900 KB, sorted with the Burrows-Wheeler transform and
 * written with Huffman codes.
 */
final class Bzip2 {

    private static final int SIGNATURE = 0x425a68; // BZh
    private static final long BLOCK = 0x314159265359L;
    private static final long END = 0x177245385090L;

    private static final int GROUP_SIZE = 50; // how many symbols have the same code
    private static final int MAX_CODE_LENGTH = 20;

    private static final int RUN_A = 0; // how often the first byte comes, as a number with the digits 1 and 2
    private static final int RUN_B = 1;

    private static final int NONE = 256; // no byte

    private final byte[] data;
    private int position; // in bits

    private final byte[] output;
    private int size;

    private Bzip2(byte[] data, int size) {
        this.data = data;
        this.output = new byte[size];
    }

    /**
     * @param size of what it is unpacked
     */
    static byte[] unpack(byte[] data, int size) throws IOException {
        Bzip2 bzip2 = new Bzip2(data, size);
        bzip2.unpack();
        if (bzip2.size != size) {
            throw new IOException("bzip2 data has " + bzip2.size + " of " + size + " bytes");
        }
        return bzip2.output;
    }

    private void unpack() throws IOException {
        if (read(24) != SIGNATURE) {
            throw new IOException("bzip2 data begins with 0x" + Integer.toHexString(data[0] & 0xff) + Integer.toHexString(data[1] & 0xff));
        }
        int blockSize = (read(8) - '0') * 100_000;
        while (true) {
            long type = (long) read(24) << 24 | read(24);
            int checksum = read(16) << 16 | read(16);
            if (type == END) {
                return;
            }
            if (type != BLOCK) {
                throw new IOException("bzip2 block 0x" + Long.toHexString(type) + " before the bit " + position);
            }
            int start = size;
            unpackBlock(blockSize);
            if (getChecksum(start) != checksum) {
                throw new IOException("Wrong checksum of the bzip2 block that ends at the bit " + position);
            }
        }
    }

    /**
     * That of bzip2 takes the bits of a byte the other way round than the usual CRC-32.
     */
    private int getChecksum(int start) {
        int checksum = -1;
        for (int i = start; i < size; i++) {
            checksum ^= output[i] << 24;
            for (int bit = 0; bit < 8; bit++) {
                checksum = checksum << 1 ^ (checksum < 0 ? 0x04c11db7 : 0);
            }
        }
        return ~checksum;
    }

    /**
     * @param count up to 24 bits
     */
    private int read(int count) {
        int value = 0;
        for (int i = 0; i < count; i++) {
            value = value << 1 | data[position >> 3] >> (7 - (position & 7)) & 1;
            position++;
        }
        return value;
    }

    private void unpackBlock(int blockSize) throws IOException {
        if (read(1) != 0) {
            throw new IOException("Randomized bzip2 block before the bit " + position);
        }
        int origin = read(24);
        byte[] symbols = readSymbols();
        int alphabetSize = symbols.length + 2;
        int groups = read(3);
        byte[] selectors = readSelectors(groups);
        Code[] codes = new Code[groups];
        for (int i = 0; i < groups; i++) {
            codes[i] = readCode(alphabetSize);
        }

        int[] block = new int[blockSize];
        int count = 0;
        int run = 0;
        int digit = 1;
        for (int i = 0; ; i++) {
            int symbol = codes[selectors[i / GROUP_SIZE]].read();
            if (symbol == RUN_A || symbol == RUN_B) {
                run += digit << symbol;
                digit <<= 1;
                continue;
            }
            for (; run > 0; run--) {
                block[count++] = symbols[0] & 0xff;
            }
            digit = 1;
            if (symbol == alphabetSize - 1) {
                break;
            }
            block[count++] = moveToFront(symbols, symbol - 1) & 0xff;
        }
        write(block, count, origin);
    }

    /**
     * @return the bytes that the block has
     */
    private byte[] readSymbols() {
        int ranges = read(16);
        byte[] symbols = new byte[256];
        int count = 0;
        for (int range = 0; range < 16; range++) {
            if ((ranges & 0x8000 >> range) == 0) {
                continue;
            }
            int used = read(16);
            for (int i = 0; i < 16; i++) {
                if ((used & 0x8000 >> i) != 0) {
                    symbols[count++] = (byte) (range * 16 + i);
                }
            }
        }
        return Arrays.copyOf(symbols, count);
    }

    /**
     * @return which of the codes each group of symbols has
     */
    private byte[] readSelectors(int groups) {
        byte[] order = new byte[groups];
        for (int i = 0; i < groups; i++) {
            order[i] = (byte) i;
        }
        byte[] selectors = new byte[read(15)];
        for (int i = 0; i < selectors.length; i++) {
            int index = 0;
            while (read(1) == 1) {
                index++;
            }
            selectors[i] = moveToFront(order, index);
        }
        return selectors;
    }

    private static byte moveToFront(byte[] list, int index) {
        byte value = list[index];
        System.arraycopy(list, 0, list, 1, index);
        list[0] = value;
        return value;
    }

    private Code readCode(int alphabetSize) {
        int[] lengths = new int[alphabetSize];
        int length = read(5);
        for (int i = 0; i < alphabetSize; i++) {
            while (read(1) == 1) {
                length += read(1) == 0 ? 1 : -1;
            }
            lengths[i] = length;
        }
        return new Code(lengths);
    }

    /**
     * Huffman codes, which are given out in the order of their length, and of the symbols with the same one.
     */
    private final class Code {

        private final int[] symbols;
        private final int[] counts = new int[MAX_CODE_LENGTH + 1]; // by the length

        private Code(int[] lengths) {
            symbols = new int[lengths.length];
            int count = 0;
            for (int length = 1; length <= MAX_CODE_LENGTH; length++) {
                for (int symbol = 0; symbol < lengths.length; symbol++) {
                    if (lengths[symbol] == length) {
                        symbols[count++] = symbol;
                        counts[length]++;
                    }
                }
            }
        }

        private int read() {
            int code = 0;
            int first = 0;
            int index = 0;
            for (int length = 1; ; length++) {
                code |= Bzip2.this.read(1);
                int count = counts[length];
                if (code - first < count) {
                    return symbols[index + code - first];
                }
                index += count;
                first = first + count << 1;
                code <<= 1;
            }
        }
    }

    /**
     * Undoes the transform. Four bytes that are the same have the number of further ones behind them.
     */
    private void write(int[] block, int count, int origin) {
        int[] starts = new int[257];
        for (int i = 0; i < count; i++) {
            starts[block[i] + 1]++;
        }
        for (int i = 0; i < 256; i++) {
            starts[i + 1] += starts[i];
        }
        for (int i = 0; i < count; i++) {
            block[starts[block[i] & 0xff]++] |= i << 8; // the lower byte stays, above it is where the next one is
        }
        int next = block[origin] >>> 8;
        int previous = NONE;
        int same = 0;
        for (int i = 0; i < count; i++) {
            int entry = block[next];
            byte value = (byte) entry;
            next = entry >>> 8;
            if (same == 4) {
                Arrays.fill(output, size, size + (value & 0xff), (byte) previous);
                size += value & 0xff;
                same = 0;
                previous = NONE;
                continue;
            }
            same = value == previous ? same + 1 : 1;
            previous = value;
            output[size++] = value;
        }
    }

}
