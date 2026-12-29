package com.github.unidbg.unix;

/**
 * What a thread has in the registers of the CPU for hardware breakpoints and watchpoints, as its kernel tells it. All are 0 at first.
 */
public final class DebugRegisters {

    public static final int COUNT = 16; // of each, that the architecture has at most

    /** Of a control register: it is on, for code that is not the kernel. */
    public static final int ENABLED = 1, USER = 2 << 1;
    /** Of the control register of a watchpoint: the accesses that it is for. */
    public static final int LOAD = 1 << 3, STORE = 1 << 4;
    /** Of a control register: the bytes behind the address that count, a bit for each. */
    public static final int BYTES_SHIFT = 5, BYTES_MASK = 0xff;
    /** Of the control register of a watchpoint: the low bits of the address that do not count, for more than 8 bytes. */
    private static final int MASK_SHIFT = 24, MASK_MASK = 0x1f;

    /** DBGBVR and DBGBCR. */
    public final long[] breakpointAddresses = new long[COUNT], breakpointControls = new long[COUNT];
    /** DBGWVR and DBGWCR. */
    public final long[] watchpointAddresses = new long[COUNT], watchpointControls = new long[COUNT];

    boolean isBreakpoint(int index) {
        return (breakpointControls[index] & ENABLED) != 0;
    }

    /**
     * @param access {@link #LOAD} or {@link #STORE}
     */
    boolean isWatchpoint(int index, int access) {
        return (watchpointControls[index] & ENABLED) != 0 && (watchpointControls[index] & access) != 0 && getBytes(index) != 0;
    }

    boolean breaksAt(long address) {
        for (int i = 0; i < COUNT; i++) {
            if (isBreakpoint(i) && breakpointAddresses[i] == address) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param access {@link #LOAD} or {@link #STORE}
     */
    boolean watches(long address, int size, int access) {
        for (int i = 0; i < COUNT; i++) {
            if (isWatchpoint(i, access) && address <= getWatchedEnd(i) && address + size > getWatchedBegin(i)) {
                return true;
            }
        }
        return false;
    }

    private int getMask(int index) {
        return (int) (watchpointControls[index] >> MASK_SHIFT & MASK_MASK);
    }

    private int getBytes(int index) {
        return (int) (watchpointControls[index] >> BYTES_SHIFT & BYTES_MASK);
    }

    long getWatchedBegin(int index) {
        int mask = getMask(index);
        return mask == 0 ? watchpointAddresses[index] + Integer.numberOfTrailingZeros(getBytes(index)) : watchpointAddresses[index] & -1L << mask;
    }

    /**
     * @return the last byte
     */
    long getWatchedEnd(int index) {
        int mask = getMask(index);
        return mask == 0 ? watchpointAddresses[index] + 31 - Integer.numberOfLeadingZeros(getBytes(index)) : watchpointAddresses[index] | (1L << mask) - 1;
    }

}
