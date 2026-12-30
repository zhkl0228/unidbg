package com.github.unidbg.arm.backend.kvm;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.Detachable;
import com.github.unidbg.arm.backend.Stage1PageTables;

import java.util.function.Consumer;

/**
 * The read / write hooks of a backend, each on one of the CPU's hardware watchpoints, and the reporting of accesses to
 * them as unicorn reports them.
 */
final class KvmWatchpoints {

    interface Listener {
        /**
         * The hooks changed: whether any is on, and whether every one only looks, so the guest may record the accesses.
         */
        void onChange(boolean watching, boolean replayable);
    }

    private final Kvm kvm;
    private final Stage1PageTables tables;
    private final Backend backend;
    private final Listener listener;

    /**
     * The hooks by the watchpoint each takes, null for a free one.
     */
    private final KvmWatchpoint[] watchpoints;

    /**
     * Whether any hook is on, and any write hook.
     */
    private boolean watching;
    private boolean watchingWrites;

    private boolean reporting;

    KvmWatchpoints(Kvm kvm, Stage1PageTables tables, Backend backend, Listener listener) {
        this.kvm = kvm;
        this.tables = tables;
        this.backend = backend;
        this.listener = listener;
        this.watchpoints = new KvmWatchpoint[kvm.getWRPs()];
    }

    void add(Detachable callback, long begin, long end, Object user, boolean write) {
        for (int i = 0; i < watchpoints.length; i++) {
            if (watchpoints[i] == null) {
                final int slot = i;
                final KvmWatchpoint watchpoint = new KvmWatchpoint(callback, begin, end, user, write);
                watchpoints[slot] = watchpoint;
                kvm.set_watchpoint(slot, watchpoint.registers.dbgwvr, watchpoint.registers.dbgwcr);
                update();
                callback.onAttach(() -> {
                    if (watchpoints[slot] == watchpoint) {
                        watchpoints[slot] = null;
                        kvm.set_watchpoint(slot, 0, 0);
                        update();
                    }
                });
                return;
            }
        }
        throw new UnsupportedOperationException("Max WRPs: " + watchpoints.length);
    }

    private void update() {
        watching = false;
        boolean replayable = true;
        watchingWrites = false;
        for (KvmWatchpoint watchpoint : watchpoints) {
            if (watchpoint != null) {
                watching = true;
                watchingWrites |= watchpoint.write;
                replayable &= watchpoint.replayable();
            }
        }
        kvm.set_watching(watching);
        listener.onChange(watching, replayable);
    }

    boolean watching() {
        return watching;
    }

    /**
     * Whether a hook is being called for an access.
     */
    boolean reporting() {
        return reporting;
    }

    /**
     * The hook being called starts runs, which it is not called for.
     *
     * @return what has {@link #reporting()} be as it was
     */
    Runnable suspendReport() {
        boolean reporting = this.reporting;
        this.reporting = false;
        return () -> this.reporting = reporting;
    }

    /**
     * Whether no write hook is on, for the data aborts to report nothing.
     */
    boolean noWriteHooks() {
        return !watchingWrites;
    }

    /**
     * Whether a read hook, or a write hook, takes an access beginning at the address.
     */
    boolean watched(boolean write, long address) {
        for (KvmWatchpoint watchpoint : watchpoints) {
            if (watchpoint != null && watchpoint.write == write && watchpoint.covers(address)) {
                return true;
            }
        }
        return false;
    }

    /**
     * The read hooks, or the write hooks, that take an access beginning at the address.
     */
    void forEach(boolean write, long address, Consumer<KvmWatchpoint> action) {
        for (KvmWatchpoint watchpoint : watchpoints) {
            if (watchpoint != null && watchpoint.write == write && watchpoint.covers(address)) {
                action.accept(watchpoint);
            }
        }
    }

    /**
     * Whether EL0 faults on the access: as unicorn tells, a byte of it is in a page EL0 may not read, or write, the
     * first or one it runs into.
     */
    boolean faults(boolean write, long address, int size) {
        return tables.denies(address, write) || tables.denies(address + size - 1, write);
    }

    /**
     * Calls the hooks whose range the access begins in. False for an access that faults, see
     * {@link #faults(boolean, long, int)}, the instruction making no more: like unicorn, a write is reported before it
     * faults, a read only when it can be done.
     */
    boolean reportAccess(boolean write, long address, int size, long value) {
        boolean faults = faults(write, address, size);
        if (faults && !write) {
            return false;
        }
        reporting = true;
        try {
            forEach(write, address, watchpoint -> watchpoint.onAccess(backend, address, size, value));
        } finally {
            reporting = false;
        }
        return !faults;
    }

    /**
     * Calls the hooks for size bytes at the address, as unicorn does, 8 at most at a time, with the values of a write.
     * False at an access that faults, as {@link #reportAccess(boolean, long, int, long)}.
     */
    boolean report(boolean write, long address, byte[] bytes, int size) {
        for (int off = 0; off < size; off += 8) {
            int chunk = Math.min(size - off, 8);
            long value = 0;
            for (int i = 0; i < chunk; i++) {
                value |= (bytes[off + i] & 0xffL) << (i * 8);
            }
            if (!reportAccess(write, address + off, chunk, value)) {
                return false;
            }
        }
        return true;
    }
}
