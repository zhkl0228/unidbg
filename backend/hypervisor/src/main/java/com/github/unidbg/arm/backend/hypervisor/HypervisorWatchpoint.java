package com.github.unidbg.arm.backend.hypervisor;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.ReplayableReadHook;
import com.github.unidbg.arm.backend.ReplayableWriteHook;
import com.github.unidbg.arm.backend.WriteHook;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * A read or write hook on a hardware watchpoint. The native code decodes the instruction a watchpoint stops and
 * reports the accesses that begin in [begin, end], both ends inclusive like unicorn's, the way unicorn does: each
 * register on its own, 16 bytes as two 8-byte halves.
 */
class HypervisorWatchpoint {

    private static final Logger log = LoggerFactory.getLogger(HypervisorWatchpoint.class);

    /** DBGWCR: E=1 (enabled), PAC=0b10 (EL1 & EL0) */
    private static final long DBGWCR_ENABLE = 0x5L;
    /** DBGWCR LSC field: store only */
    private static final long DBGWCR_LSC_STORE = 0b10L << 3;
    /** DBGWCR LSC field: load only */
    private static final long DBGWCR_LSC_LOAD = 0b01L << 3;
    /** DBGWCR BAS field bit offset */
    private static final int DBGWCR_BAS_SHIFT = 5;
    /** DBGWCR MASK field bit offset */
    private static final int DBGWCR_MASK_SHIFT = 24;
    /** Full byte-address-select mask (all 8 bytes selected) */
    private static final long DBGWCR_BAS_FULL = 0xFFL;
    /** The largest region a watchpoint covers, its MASK field at 31 */
    private static final long MAX_REGION = 1L << 31;

    private final ReadHook readHook;
    private final WriteHook writeHook;
    private final long begin;
    private final long end;
    private final Object userData;
    private final int slot;
    private final boolean isWrite;

    private final long dbgwcr, dbgwvr;

    HypervisorWatchpoint(Object callback, long begin, long end, Object userData, int slot, boolean isWrite) {
        if (begin > end) {
            throw new IllegalArgumentException("Watchpoint begin must not be above end: begin=0x" + Long.toHexString(begin) + ", end=0x" + Long.toHexString(end));
        }

        long size = end - begin + 1;
        if (size > MAX_REGION) {
            throw new IllegalArgumentException("too large size=0x" + Long.toHexString(size));
        }

        if (isWrite) {
            this.writeHook = (WriteHook) callback;
            this.readHook = null;
        } else {
            this.readHook = (ReadHook) callback;
            this.writeHook = null;
        }
        this.begin = begin;
        this.end = end;
        this.userData = userData;
        this.slot = slot;
        this.isWrite = isWrite;

        long[] config = computeWatchpointConfig(begin, size, isWrite);
        if (config == null) {
            throw new UnsupportedOperationException("Failed to find a power-of-2 aligned region for watchpoint: begin=0x" + Long.toHexString(begin) + ", end=0x" + Long.toHexString(end));
        }
        this.dbgwcr = config[0];
        this.dbgwvr = config[1];
    }

    /**
     * Finds the smallest power-of-2 aligned region that covers [begin, begin+size),
     * and computes the DBGWCR/DBGWVR register values for the ARM watchpoint hardware.
     *
     * @return {dbgwcr, dbgwvr} or null if no suitable region found
     */
    private static long[] computeWatchpointConfig(long begin, long size, boolean isWrite) {
        long dbgwcr = DBGWCR_ENABLE | (isWrite ? DBGWCR_LSC_STORE : DBGWCR_LSC_LOAD);
        for (int i = 2; i <= 31; i++) {
            long bytes = 1L << i;
            long dbgwvr = begin & ~(bytes - 1);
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
                dbgwcr |= (bas << DBGWCR_BAS_SHIFT);
                dbgwcr |= ((long) maskBits << DBGWCR_MASK_SHIFT);

                if (log.isDebugEnabled()) {
                    log.debug("begin=0x{}, end=0x{}, dbgwvr=0x{}, dbgwcr=0x{}, offset={}, size={}, i={}", Long.toHexString(begin), Long.toHexString(begin + size), Long.toHexString(dbgwvr), Long.toHexString(dbgwcr), offset, size, i);
                }
                return new long[]{dbgwcr, dbgwvr};
            }
        }
        return null;
    }

    final void install(Hypervisor hypervisor) {
        hypervisor.install_watchpoint(slot, dbgwcr, dbgwvr, begin, end, isWrite);
    }

    final boolean isWrite() {
        return isWrite;
    }

    /**
     * Whether the hook only looks, so the guest may record its accesses and have them replayed.
     */
    final boolean isReplayable() {
        return isWrite ? writeHook instanceof ReplayableWriteHook : readHook instanceof ReplayableReadHook;
    }

    /**
     * Like unicorn, whether an access beginning at the address goes to this hook.
     */
    final boolean covers(long address) {
        return address >= begin && address <= end;
    }

    final void onAccess(Backend backend, long address, int size, long value) {
        if (isWrite) {
            writeHook.hook(backend, address, size, value, userData);
        } else {
            readHook.hook(backend, address, size, userData);
        }
    }
}
