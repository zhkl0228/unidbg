package com.github.unidbg.arm.backend.hypervisor;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.ReplayableReadHook;
import com.github.unidbg.arm.backend.ReplayableWriteHook;
import com.github.unidbg.arm.backend.WatchpointRegisters;
import com.github.unidbg.arm.backend.WriteHook;

/**
 * A read or write hook on a hardware watchpoint. The native code decodes the instruction a watchpoint stops and
 * reports the accesses that begin in [begin, end], both ends inclusive like unicorn's, the way unicorn does: each
 * register on its own, 16 bytes as two 8-byte halves.
 */
class HypervisorWatchpoint {

    /**
     * A {@link WriteHook} if isWrite, else a {@link ReadHook}.
     */
    private final Object callback;
    private final long begin;
    private final long end;
    private final Object userData;
    private final int slot;
    private final boolean isWrite;

    private final long dbgwcr, dbgwvr;

    HypervisorWatchpoint(Object callback, long begin, long end, Object userData, int slot, boolean isWrite) {
        this.callback = isWrite ? (WriteHook) callback : (ReadHook) callback;
        this.begin = begin;
        this.end = end;
        this.userData = userData;
        this.slot = slot;
        this.isWrite = isWrite;

        WatchpointRegisters registers = WatchpointRegisters.of(callback, begin, end, isWrite);
        this.dbgwcr = registers.dbgwcr;
        this.dbgwvr = registers.dbgwvr;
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
        return isWrite ? callback instanceof ReplayableWriteHook : callback instanceof ReplayableReadHook;
    }

    final void onAccess(Backend backend, long address, int size, long value) {
        if (isWrite) {
            ((WriteHook) callback).hook(backend, address, size, value, userData);
        } else {
            ((ReadHook) callback).hook(backend, address, size, userData);
        }
    }
}
