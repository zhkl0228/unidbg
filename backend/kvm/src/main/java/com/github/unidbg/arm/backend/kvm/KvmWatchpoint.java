package com.github.unidbg.arm.backend.kvm;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.ReplayableReadHook;
import com.github.unidbg.arm.backend.ReplayableWriteHook;
import com.github.unidbg.arm.backend.WatchpointRegisters;
import com.github.unidbg.arm.backend.WriteHook;

/**
 * A read or write hook on a hardware watchpoint, which takes the accesses that begin in [begin, end], both ends
 * inclusive like unicorn's.
 */
final class KvmWatchpoint {

    /**
     * A {@link WriteHook} if write, else a {@link ReadHook}.
     */
    private final Object callback;
    private final long begin;
    private final long end;
    private final Object user;
    final boolean write;
    final WatchpointRegisters registers;

    KvmWatchpoint(Object callback, long begin, long end, Object user, boolean write) {
        this.registers = WatchpointRegisters.of(callback, begin, end, write);
        this.callback = write ? (WriteHook) callback : (ReadHook) callback;
        this.begin = begin;
        this.end = end;
        this.user = user;
        this.write = write;
    }

    /**
     * Whether the hook only looks, so the guest may record its accesses and have them replayed.
     */
    boolean replayable() {
        return write ? callback instanceof ReplayableWriteHook : callback instanceof ReplayableReadHook;
    }

    /**
     * Like unicorn, whether an access beginning at the address goes to this hook.
     */
    boolean covers(long address) {
        return Long.compareUnsigned(address, begin) >= 0 && Long.compareUnsigned(address, end) <= 0;
    }

    void onAccess(Backend backend, long address, int size, long value) {
        if (write) {
            ((WriteHook) callback).hook(backend, address, size, value, user);
        } else {
            ((ReadHook) callback).hook(backend, address, size, user);
        }
    }
}
