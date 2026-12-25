package net.fornwall.jelf;

/**
 * The relocations of DT_RELR, or of the same format DT_ANDROID_RELR: the words of the library that hold an offset in it,
 * which the address it is loaded at is added to. An even entry is the offset of such a word. An odd one is a bitmap of the
 * words after the last one covered: bit 1 for the first of them.
 */
public class ElfRelativeRelocations {

    /**
     * The offsets of the words.
     */
    public final long[] offsets;

    ElfRelativeRelocations(ElfParser parser, long fileOffset, int size) {
        final int wordSize = parser.elfFile.objectSize == ElfFile.CLASS_32 ? 4 : 8;
        final long mask = wordSize == 4 ? 0xffffffffL : -1L;
        final long[] entries = new long[size / wordSize];
        int count = 0;
        parser.seek(fileOffset);
        for (int i = 0; i < entries.length; i++) {
            entries[i] = parser.readIntOrLong() & mask;
            count += (entries[i] & 1) == 0 ? 1 : Long.bitCount(entries[i]) - 1;
        }

        offsets = new long[count];
        int index = 0;
        long next = 0;
        for (long entry : entries) {
            if ((entry & 1) == 0) {
                offsets[index++] = entry;
                next = entry + wordSize;
                continue;
            }
            for (int bit = 1; bit < wordSize * 8; bit++) {
                if ((entry >>> bit & 1) != 0) {
                    offsets[index++] = next + (long) (bit - 1) * wordSize;
                }
            }
            next += (wordSize * 8L - 1) * wordSize;
        }
    }

}
