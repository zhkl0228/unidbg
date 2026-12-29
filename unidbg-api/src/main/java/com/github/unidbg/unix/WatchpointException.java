package com.github.unidbg.unix;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.GuestFaultException;

import java.util.Locale;

/**
 * An access that a watchpoint of the guest stops. The CPU does so before the instruction does anything, where a backend may have run it
 * once a hook sees the access.
 */
final class WatchpointException extends GuestFaultException {

    private final long context;
    private final byte[] data;

    /**
     * Call from the hook that sees the access.
     *
     * @param data what is there before the access, null for a read
     */
    WatchpointException(Backend backend, EventMemHook.UnmappedType access, long address, byte[] data) {
        super("Watchpoint: " + access.name().toLowerCase(Locale.ROOT) + " at 0x" + Long.toHexString(address), null, Kind.WATCHPOINT, access, address);
        this.data = data;
        this.context = backend.context_alloc();
        backend.context_save(context);
    }

    /**
     * Has the instruction not run, once the backend has stopped.
     */
    void undo(Backend backend) {
        backend.context_restore(context);
        backend.context_free(context);
        if (data != null) {
            backend.mem_write(getAddress(), data);
        }
    }

}
