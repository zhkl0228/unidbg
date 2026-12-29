package com.github.unidbg.arm.backend;

/**
 * DBGWCR_EL1 and DBGWVR_EL1 of an AArch64 hardware watchpoint on the loads or the stores of EL0 to [begin, end], both
 * ends inclusive like unicorn's: the smallest power-of-2 aligned region that holds the range, of up to 2 GB. The
 * hardware stops any access to the region, of which a backend reports those that begin in the range.
 */
public final class WatchpointRegisters {

    /** E=1 (enabled), PAC=0b10 (EL0) */
    private static final long DBGWCR_ENABLE = 0x5L;
    /** LSC: stores */
    private static final long DBGWCR_LSC_STORE = 0b10L << 3;
    /** LSC: loads */
    private static final long DBGWCR_LSC_LOAD = 0b01L << 3;
    private static final int DBGWCR_BAS_SHIFT = 5;
    private static final int DBGWCR_MASK_SHIFT = 24;
    /** BAS: all 8 bytes, as a region of more than 8 bytes has it */
    private static final long DBGWCR_BAS_FULL = 0xffL;
    /** The largest region, MASK at 31 */
    private static final long MAX_REGION = 1L << 31;

    public final long dbgwcr;
    public final long dbgwvr;

    /**
     * @param hook that is added for the range
     */
    public static WatchpointRegisters of(Object hook, long begin, long end, boolean write) {
        return new WatchpointRegisters(hook instanceof OverlapHook ? ((OverlapHook) hook).getWatchedBegin() : begin, end, write);
    }

    public WatchpointRegisters(long begin, long end, boolean write) {
        if (Long.compareUnsigned(begin, end) > 0) {
            throw new IllegalArgumentException("Watchpoint begin must not be above end: begin=0x" + Long.toHexString(begin) + ", end=0x" + Long.toHexString(end));
        }
        long size = end - begin + 1;
        if (Long.compareUnsigned(size, MAX_REGION) > 0) {
            throw new IllegalArgumentException("too large size=0x" + Long.toHexString(size));
        }
        long dbgwcr = DBGWCR_ENABLE | (write ? DBGWCR_LSC_STORE : DBGWCR_LSC_LOAD);
        for (int i = 2; i <= 31; i++) {
            long bytes = 1L << i;
            long dbgwvr = begin & -bytes;
            long offset = begin - dbgwvr;
            if (offset + size <= bytes) {
                long bas;
                int maskBits;
                if (i <= 3) {
                    maskBits = 0;
                    bas = 0;
                    for (long m = 0; m < size; m++) {
                        bas |= (1L << (offset + m));
                    }
                } else {
                    maskBits = i;
                    bas = DBGWCR_BAS_FULL;
                }
                this.dbgwcr = dbgwcr | bas << DBGWCR_BAS_SHIFT | (long) maskBits << DBGWCR_MASK_SHIFT;
                this.dbgwvr = dbgwvr;
                return;
            }
        }
        throw new UnsupportedOperationException("Failed to find a power-of-2 aligned region for watchpoint: begin=0x" + Long.toHexString(begin) + ", end=0x" + Long.toHexString(end));
    }
}
