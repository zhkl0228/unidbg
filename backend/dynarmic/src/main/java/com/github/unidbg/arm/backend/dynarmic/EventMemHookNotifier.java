package com.github.unidbg.arm.backend.dynarmic;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.EventMemHook;
import unicorn.UnicornConst;

public class EventMemHookNotifier {

    private final EventMemHook callback;
    private final int type;
    private final Object user_data;

    public EventMemHookNotifier(EventMemHook callback, int type, Object user_data) {
        this.callback = callback;
        this.type = type;
        this.user_data = user_data;
    }

    /**
     * An access to memory nothing maps: access is an ACCESS_ constant of {@link Dynarmic}.
     */
    public void notify(Backend backend, int access, long address, int size, long value) {
        int hookType;
        EventMemHook.UnmappedType unmappedType;
        switch (access) {
            case Dynarmic.ACCESS_READ:
                hookType = UnicornConst.UC_HOOK_MEM_READ_UNMAPPED;
                unmappedType = EventMemHook.UnmappedType.Read;
                break;
            case Dynarmic.ACCESS_WRITE:
                hookType = UnicornConst.UC_HOOK_MEM_WRITE_UNMAPPED;
                unmappedType = EventMemHook.UnmappedType.Write;
                break;
            case Dynarmic.ACCESS_FETCH:
                hookType = UnicornConst.UC_HOOK_MEM_FETCH_UNMAPPED;
                unmappedType = EventMemHook.UnmappedType.Fetch;
                break;
            default:
                throw new IllegalArgumentException("Unknown access: " + access);
        }
        if ((type & hookType) != 0) {
            callback.hook(backend, address, size, value, user_data, unmappedType);
        }
    }
}
