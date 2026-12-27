package com.github.unidbg.ios.firmware;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Unpacks LZFSE, which the disk images since iOS 13 have. The <a href="https://github.com/lzfse/lzfse">reference
 * implementation</a> of Apple describes it.
 *
 * <p>The data is a row of blocks. A block has all its literals first, and then matches of three values each: the count of the
 * literals to copy, the count of bytes to repeat, and how far back these are.
 */
final class Lzfse {

    private static final int END = 0x24787662; // bvx$
    private static final int RAW = 0x2d787662; // bvx-
    private static final int PACKED = 0x32787662; // bvx2
    private static final int SIMPLE = 0x6e787662; // bvxn: LZVN, without the coding by how often a value occurs

    private static final int COUNT_STATES = 64;
    private static final int DISTANCE_STATES = 256;
    private static final int LITERAL_STATES = 1024;

    /*
     * A symbol stands for the values from the end of the last one on, as many as these bits behind it tell apart.
     */
    private static final int[] LITERALS_BITS = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8};
    private static final int[] MATCH_BITS = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11};
    private static final int[] DISTANCE_BITS = new int[64];
    private static final int[] LITERAL_BITS = new int[256]; // it is the byte itself

    static {
        for (int i = 0; i < DISTANCE_BITS.length; i++) {
            DISTANCE_BITS[i] = i / 4;
        }
    }

    private final ByteBuffer in;
    private final byte[] out;
    private int count;

    private Lzfse(byte[] data, int size) {
        this.in = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        this.out = new byte[size];
    }

    /**
     * @param size what it has unpacked
     */
    static byte[] unpack(byte[] data, int size) throws IOException {
        Lzfse lzfse = new Lzfse(data, size);
        lzfse.unpack();
        return lzfse.out;
    }

    private void unpack() throws IOException {
        for (int magic = in.getInt(); magic != END; magic = in.getInt()) {
            int size = in.getInt();
            switch (magic) {
                case RAW:
                    copyLiterals(size);
                    break;
                case PACKED:
                    unpackBlock(in.position() - 8);
                    break;
                case SIMPLE: {
                    int end = in.getInt() + in.position();
                    unpackSimpleBlock();
                    if (in.position() != end) {
                        throw new IOException("The block ends at " + end + ", not at " + in.position());
                    }
                    break;
                }
                default:
                    throw new IOException("Unknown block 0x" + Integer.toHexString(magic) + " before " + in.position());
            }
        }
        if (count != out.length) {
            throw new IOException(count + " bytes are unpacked, not " + out.length);
        }
    }

    private void copyLiterals(int length) {
        in.get(out, count, length);
        count += length;
    }

    /**
     * What is repeated may have parts that it makes itself.
     */
    private void copyMatch(int distance, int length) {
        if (distance >= length) {
            System.arraycopy(out, count - distance, out, count, length);
            count += length;
            return;
        }
        for (int end = count + length; count < end; count++) {
            out[count] = out[count - distance];
        }
    }

    private void unpackBlock(int start) {
        long first = in.getLong(), second = in.getLong(), third = in.getLong();
        int end = start + (int) third;
        Frequencies frequencies = new Frequencies(end);
        Table literalsTable = new Table(COUNT_STATES, frequencies, LITERALS_BITS);
        Table matchTable = new Table(COUNT_STATES, frequencies, MATCH_BITS);
        Table distanceTable = new Table(DISTANCE_STATES, frequencies, DISTANCE_BITS);
        Table literalTable = new Table(LITERAL_STATES, frequencies, LITERAL_BITS);

        byte[] literals = new byte[getField(first, 0, 20)];
        end += getField(first, 20, 20);
        Bits bits = new Bits(end, getField(first, 60, 3));
        State[] states = new State[4]; // which take turns
        for (int i = 0; i < states.length; i++) {
            states[i] = new State(literalTable, getField(second, i * 10, 10));
        }
        for (int i = 0; i < literals.length; i += states.length) {
            bits.fill();
            literals[i] = (byte) states[0].next(bits);
            literals[i + 1] = (byte) states[1].next(bits);
            literals[i + 2] = (byte) states[2].next(bits);
            literals[i + 3] = (byte) states[3].next(bits);
        }

        end += getField(second, 40, 20);
        bits = new Bits(end, getField(second, 60, 3));
        State literalsState = new State(literalsTable, getField(third, 32, 10));
        State matchState = new State(matchTable, getField(third, 42, 10));
        State distanceState = new State(distanceTable, getField(third, 52, 10));
        int position = 0, distance = 0;
        for (int i = getField(first, 40, 20); i > 0; i--) {
            bits.fill();
            int length = literalsState.next(bits), match = matchState.next(bits), next = distanceState.next(bits);
            if (next != 0) { // otherwise the one before counts again
                distance = next;
            }
            System.arraycopy(literals, position, out, count, length);
            position += length;
            count += length;
            copyMatch(distance, match);
        }
        in.position(end);
    }

    private static int getField(long value, int offset, int size) {
        return (int) (value >>> offset) & (1 << size) - 1;
    }

    /**
     * How often each symbol is in a block, scaled to the number of states. A small number takes fewer bits.
     */
    private final class Frequencies {
        private final int end;
        private long bits;
        private int available;
        Frequencies(int end) {
            this.end = end;
        }
        int next() {
            while (available < 14 && in.position() < end) {
                bits |= (in.get() & 0xffL) << available;
                available += 8;
            }
            if ((bits & 1) == 0) {
                return take(2) >> 1;
            }
            if ((bits & 2) == 0) {
                return 2 + (take(3) >> 2);
            }
            if ((bits & 4) == 0) {
                return 4 + (take(5) >> 3);
            }
            if ((bits & 8) == 0) {
                return 8 + (take(8) >> 4);
            }
            return 24 + (take(14) >> 4);
        }
        private int take(int size) {
            int value = getField(bits, 0, size);
            bits >>>= size;
            available -= size;
            return value;
        }
    }

    /**
     * For every state its symbol and what the next state is made of: a symbol has as many states as it is frequent, and takes
     * the fewer bits the more it has.
     */
    private static final class Table {
        final int[] bits; // for the next state
        final int[] next; // which these are added to
        final int[] valueBits;
        final int[] values;
        Table(int states, Frequencies frequencies, int[] symbolBits) {
            this.bits = new int[states];
            this.next = new int[states];
            this.valueBits = new int[states];
            this.values = new int[states];
            int state = 0, value = 0;
            for (int size : symbolBits) {
                int frequency = frequencies.next();
                int shift = Integer.numberOfLeadingZeros(frequency) - Integer.numberOfLeadingZeros(states);
                int longer = (2 * states >> shift) - frequency; // so many take one bit more than the others
                for (int i = 0; i < frequency; i++, state++) {
                    bits[state] = i < longer ? shift : shift - 1;
                    next[state] = i < longer ? (frequency + i << shift) - states : i - longer << shift - 1;
                    valueBits[state] = size;
                    values[state] = value;
                }
                value += 1 << size;
            }
        }
    }

    private static final class State {
        private final Table table;
        private int state;
        State(Table table, int state) {
            this.table = table;
            this.state = state;
        }
        int next(Bits in) {
            int current = state, valueBits = table.valueBits[current];
            int bits = in.take(table.bits[current] + valueBits);
            state = table.next[current] + (bits >>> valueBits);
            return table.values[current] + (bits & (1 << valueBits) - 1);
        }
    }

    /**
     * They are read from the end, where the last byte has unused ones.
     */
    private final class Bits {
        private int position;
        private long bits;
        private int available;
        Bits(int end, int used) {
            this.position = end;
            this.available = used - 7;
        }
        /**
         * Enough for four literals or for the three values of a match.
         */
        void fill() {
            while (available < 56) {
                bits = bits << 8 | in.get(--position) & 0xff;
                available += 8;
            }
        }
        int take(int size) {
            available -= size;
            int value = (int) (bits >>> available);
            bits &= (1L << available) - 1;
            return value;
        }
    }

    private void unpackSimpleBlock() throws IOException {
        int distance = 0;
        while (true) {
            int code = in.get() & 0xff, literals = 0, match = 0;
            switch (code >> 4) {
                case 0xe:
                    literals = code == 0xe0 ? 16 + (in.get() & 0xff) : code & 0xf;
                    break;
                case 0xf:
                    match = code == 0xf0 ? 16 + (in.get() & 0xff) : code & 0xf;
                    break;
                case 0xa:
                case 0xb: {
                    int more = in.getShort() & 0xffff;
                    literals = code >> 3 & 3;
                    match = 3 + ((code & 7) << 2 | more & 3);
                    distance = more >> 2;
                    break;
                }
                case 7:
                case 0xd:
                    throw new IOException("Unknown code 0x" + Integer.toHexString(code) + " before " + in.position());
                default:
                    if (code == 6) { // the end, with 7 bytes to have 8
                        in.position(in.position() + 7);
                        return;
                    }
                    if (code == 0xe || code == 0x16) { // nothing
                        continue;
                    }
                    literals = code >> 6;
                    match = 3 + (code >> 3 & 7);
                    if ((code & 7) == 7) {
                        distance = in.getShort() & 0xffff;
                    } else if ((code & 7) != 6) { // otherwise the one before counts again
                        distance = (code & 7) << 8 | in.get() & 0xff;
                    } else if (literals == 0) {
                        throw new IOException("Unknown code 0x" + Integer.toHexString(code) + " before " + in.position());
                    }
                    break;
            }
            copyLiterals(literals);
            copyMatch(distance, match);
        }
    }

}
