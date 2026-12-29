package com.github.unidbg.ios;

import org.junit.Test;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * Decodes the class Protocol of real caches, whose pointers go to _OBJC_METACLASS_$_Protocol, _OBJC_CLASS_$_NSObject,
 * __objc_empty_cache, the vtable, which is null up to iOS 13, and __OBJC_CLASS_RO_$_Protocol. The last one has the distance to the
 * next one taken out, to end the chain with it.
 */
public class SlideInfoTest {

    private static final int VERSION_2_HEADER = 40, VERSION_3_HEADER = 24;

    /** That of iOS 13.7 for arm64. */
    @Test
    public void version2() {
        ByteBuffer info = createInfo(2, 4096, VERSION_2_HEADER, 0x4000, 0x1c8 / 4);
        info.putInt(8, VERSION_2_HEADER).putInt(12, 2).putLong(24, 0xffff0000000000L);
        assertPointers(info, 0x1c8, new long[]{0x201cd0261a0L, 0x201cd026218L, 0x401801d99f0L, 0, 0x001c11e3be8L},
                0x1cd0261a0L, 0x1cd026218L, 0x1801d99f0L, 0, 0x1c11e3be8L);
    }

    /** The end of a page of iOS 10.3.3, whose last pointer goes on in the next one and is stored as it is. */
    @Test
    public void pointerOfTwoPages() {
        ByteBuffer info = createInfo(2, 4096, VERSION_2_HEADER, 0x4000, 0xff4 / 4);
        info.putInt(8, VERSION_2_HEADER).putInt(12, 2).putLong(24, 0xffff0000000000L);
        ByteBuffer page = ByteBuffer.allocate(4096).order(ByteOrder.LITTLE_ENDIAN);
        page.putLong(0xff4, 0x20188abb6ccL).putInt(0xffc, 0x88abb72c);
        SlideInfo.read(info, 0).decodePointers(page, 0, 4096);
        assertEquals(0x188abb6ccL, page.getLong(0xff4));
        assertEquals(0x88abb72c, page.getInt(0xffc));
    }

    /** That of iOS 17.7 for arm64e, where some pointers are signed. */
    @Test
    public void version3() {
        ByteBuffer info = createInfo(3, 4096, VERSION_3_HEADER, 0xffff, 0xb8);
        info.putInt(8, 2).putLong(16, 0x180000000L);
        assertPointers(info, 0xb8, new long[]{0x800d6ae168b68090L, 0x800db5ab68b68158L, 0x0008000180129540L, 0x800d9cff77537bf0L, 0x800561f86f745720L},
                0x1e8b68090L, 0x1e8b68158L, 0x180129540L, 0x1f7537bf0L, 0x1ef745720L);
    }

    /** That of iOS 18.7.13 for arm64e. */
    @Test
    public void version5() {
        ByteBuffer info = createInfo(5, 16384, VERSION_3_HEADER, 0xffff, 0x3d48);
        info.putInt(8, 2).putLong(16, 0x180000000L);
        assertPointers(info, 0x3d48, new long[]{0x801dab846d9a7ca8L, 0x801ed6ac6d9a7d98L, 0x001000000014a240L, 0x801e73fc7f91c780L, 0x800d87e06f417e10L},
                0x1ed9a7ca8L, 0x1ed9a7d98L, 0x18014a240L, 0x1ff91c780L, 0x1ef417e10L);
    }

    @Test
    public void otherVersions() {
        assertNull(SlideInfo.read(createInfo(1, 4096, VERSION_3_HEADER, 0, 0), 0));
        assertThrows(UnsupportedOperationException.class, () -> SlideInfo.read(createInfo(4, 4096, VERSION_3_HEADER, 0xffff, 0), 0));
    }

    /**
     * @param starts of the two pages: the first one has no pointers
     */
    private static ByteBuffer createInfo(int version, int pageSize, int headerSize, int... starts) {
        ByteBuffer info = ByteBuffer.allocate(headerSize + starts.length * 2).order(ByteOrder.LITTLE_ENDIAN);
        info.putInt(0, version).putInt(4, pageSize);
        for (int i = 0; i < starts.length; i++) {
            info.putShort(headerSize + i * 2, (short) starts[i]);
        }
        return info;
    }

    private static void assertPointers(ByteBuffer info, int position, long[] packed, long... expected) {
        SlideInfo slideInfo = SlideInfo.read(info, 0);
        int pageSize = slideInfo.pageSize;
        assertEquals(info.getInt(4), pageSize);
        assertFalse(slideInfo.hasPointers(0));
        assertTrue(slideInfo.hasPointers(pageSize));
        ByteBuffer page = ByteBuffer.allocate(pageSize).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < packed.length; i++) {
            page.putLong(position + i * 8, packed[i]);
        }
        slideInfo.decodePointers(page, 0, pageSize);
        long[] pointers = new long[expected.length];
        for (int i = 0; i < pointers.length; i++) {
            pointers[i] = page.getLong(position + i * 8);
        }
        assertArrayEquals(expected, pointers);
    }

}
