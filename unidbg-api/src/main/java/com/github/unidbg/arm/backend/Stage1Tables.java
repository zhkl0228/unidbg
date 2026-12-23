package com.github.unidbg.arm.backend;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * The stage 1 translation tables of the hardware backends' guests, for a TCR_EL1 with a 4 KB granule and a T0SZ of 28:
 * an identity map of the 36-bit addresses, from a level 1 table, all Normal memory of attribute 0 of MAIR_EL1.
 * <p>
 * EL0 reads, writes and runs it all but one range, which only EL1 reaches: the one of the exception vectors, as EL1
 * cannot run what EL0 could write. A level 2 and a level 3 table split the 1 GB and the 2 MB block that hold it.
 * <p>
 * With stage 1 off the guest's data accesses are to Device memory, where exclusives fault, and on Apple cores plain
 * stores too: only HCR_EL2.DC would make them Normal, which neither KVM nor Hypervisor.framework lets user space set.
 */
public class Stage1Tables {

    /**
     * The level 1, 2 and 3 table, one after the other.
     */
    public static final int SIZE = 0x3000;

    private static final long TABLE = 0b11;
    private static final long BLOCK = 0b01;
    private static final long PAGE = 0b11;
    private static final long NORMAL = 1L << 10 | 3L << 8; // AF, inner shareable, attribute 0 of MAIR_EL1
    private static final long EL0_READ_WRITE = 1L << 6;

    /**
     * @param address    where the tables go
     * @param el1Address the start of the range only EL1 reaches, which one 2 MB block holds
     * @param el1Size    its size
     */
    public static byte[] identityMap(long address, long el1Address, long el1Size) {
        long level2 = address + 0x1000;
        long level3 = level2 + 0x1000;
        long gigabyte = el1Address & ~0x3fffffffL;
        long block = el1Address & ~0x1fffffL;
        ByteBuffer buffer = ByteBuffer.allocate(SIZE).order(ByteOrder.LITTLE_ENDIAN);
        for (long i = 0; i < 64; i++) {
            long output = i << 30;
            buffer.putLong(output == gigabyte ? level2 | TABLE : output | NORMAL | EL0_READ_WRITE | BLOCK);
        }
        buffer.position(0x1000); // the 64 entries of 36-bit addresses fill the start of a page
        for (long i = 0; i < 512; i++) {
            long output = gigabyte | i << 21;
            buffer.putLong(output == block ? level3 | TABLE : output | NORMAL | EL0_READ_WRITE | BLOCK);
        }
        for (long i = 0; i < 512; i++) {
            long output = block | i << 12;
            boolean el1Only = output >= el1Address && output < el1Address + el1Size;
            buffer.putLong(output | NORMAL | (el1Only ? 0 : EL0_READ_WRITE) | PAGE);
        }
        return buffer.array();
    }

}
