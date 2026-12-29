package com.github.unidbg.ios;

import java.nio.ByteBuffer;

/**
 * How the pointers of a mapping of the dyld shared cache are packed since iOS 10, with which the kernel finds them: those of a page
 * are a chain, as some bits of each have the distance to the next one. The cache is always where it was made for, so there is no
 * slide to add.
 * <p>Those for arm64e tell too how a pointer is signed, which is left out: a target for arm64 runs with the keys turned off, on a
 * device as well, and so what checks a signature there takes a pointer that has none.
 */
abstract class SlideInfo {

    /**
     * @return null when there are no packed pointers
     */
    static SlideInfo read(ByteBuffer buffer, int offset) {
        int version = buffer.getInt(offset);
        switch (version) {
            case 1: // up to iOS 9 it only tells where the pointers are, which are as they are used
                return null;
            case 2:
                return new Version2(buffer, offset);
            case 3:
                return new Version3(buffer, offset);
            case 5:
                return new Version5(buffer, offset);
            default:
                throw new UnsupportedOperationException("slide info of version " + version);
        }
    }

    final int pageSize;
    private final ByteBuffer buffer;
    private final int pageStarts;
    private final int noPointers;
    private final int startUnit;

    private SlideInfo(ByteBuffer buffer, int offset, int pageStarts, int noPointers, int startUnit) {
        this.buffer = buffer;
        this.pageSize = buffer.getInt(offset + 4);
        this.pageStarts = offset + pageStarts;
        this.noPointers = noPointers;
        this.startUnit = startUnit;
    }

    /**
     * @return what tells where the first pointer of the page is
     */
    private int getPageStart(long offset) {
        return buffer.getShort(pageStarts + (int) (offset / pageSize) * 2) & 0xffff;
    }

    /**
     * @param offset of the page in the mapping
     */
    final boolean hasPointers(long offset) {
        return getPageStart(offset) != noPointers;
    }

    /**
     * Has the pointers of a page, which has some, as they are used.
     *
     * @param page   where it begins in data
     * @param offset of the page in the mapping
     */
    final void decodePointers(ByteBuffer data, int page, long offset) {
        int start = getPageStart(offset);
        if (start * startUnit >= pageSize) {
            throw new UnsupportedOperationException("the page at offset 0x" + Long.toHexString(offset) + " has more than one chain: 0x" + Integer.toHexString(start));
        }
        int position = page + start * startUnit;
        int distance;
        do {
            long raw = data.getLong(position);
            distance = getDistance(raw);
            data.putLong(position, decodePointer(raw));
            position += distance;
        } while (distance != 0 && position + 8 <= page + pageSize); // a last one that goes on in the next page is not encoded
    }

    /**
     * @return where the next pointer is from this one on, 0 for the last one of the page
     */
    abstract int getDistance(long raw);

    abstract long decodePointer(long raw);

    /**
     * That of arm64.
     */
    private static final class Version2 extends SlideInfo {

        private final long deltaMask;
        private final long valueAdd;

        Version2(ByteBuffer buffer, int offset) {
            super(buffer, offset, buffer.getInt(offset + 8), 0x4000, 4);
            this.deltaMask = buffer.getLong(offset + 24);
            this.valueAdd = buffer.getLong(offset + 32);
        }

        @Override
        int getDistance(long raw) {
            return (int) ((raw & deltaMask) >>> (Long.numberOfTrailingZeros(deltaMask) - 2));
        }

        @Override
        long decodePointer(long raw) {
            long value = raw & ~deltaMask;
            return value == 0 ? 0 : value + valueAdd;
        }
    }

    /**
     * That of arm64e up to iOS 17.
     */
    private static final class Version3 extends SlideInfo {

        private final long valueAdd;

        Version3(ByteBuffer buffer, int offset) {
            super(buffer, offset, 24, 0xffff, 1);
            this.valueAdd = buffer.getLong(offset + 16);
        }

        @Override
        int getDistance(long raw) {
            return (int) (raw >>> 51 & 0x7ff) * 8;
        }

        @Override
        long decodePointer(long raw) {
            return raw < 0 ? (raw & 0xffffffffL) + valueAdd : (raw & 0x7f80000000000L) << 13 | raw & 0x7ffffffffffL;
        }
    }

    /**
     * That of arm64e since iOS 18.
     */
    private static final class Version5 extends SlideInfo {

        private final long valueAdd;

        Version5(ByteBuffer buffer, int offset) {
            super(buffer, offset, 24, 0xffff, 1);
            this.valueAdd = buffer.getLong(offset + 16);
        }

        @Override
        int getDistance(long raw) {
            return (int) (raw >>> 52 & 0x7ff) * 8;
        }

        @Override
        long decodePointer(long raw) {
            long address = (raw & 0x3ffffffffL) + valueAdd;
            return raw < 0 ? address : (raw >>> 34 & 0xff) << 56 | address;
        }
    }

}
