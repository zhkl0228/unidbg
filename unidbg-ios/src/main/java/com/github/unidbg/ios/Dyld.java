package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.spi.Dlfcn;
import com.sun.jna.Pointer;

public abstract class Dyld extends Dlfcn {

    static final int RTLD_NOLOAD = 0x10; /* Do not load what is not loaded yet. */
    static final int RTLD_FIRST = 0x100; /* Mac OS X 10.5 and later */
    static final int RTLD_NEXT = (-1); /* Search subsequent objects. */
    static final int RTLD_DEFAULT = (-2); /* Use default search algorithm. */
    static final int RTLD_SELF = (-3); /* Search this and subsequent objects (Mac OS X 10.5 and later) */
    static final int RTLD_MAIN_ONLY = (-5); /* Search main executable only (Mac OS X 10.5 and later) */

    static final int ASL_OPT_STDERR = 0x00000001;

    Dyld(SvcMemory svcMemory) {
        super(svcMemory);
    }

    /**
     * @return gives this back what it has of the current process
     */
    Runnable save() {
        return () -> {};
    }

    abstract int _stub_binding_helper();

    abstract int _dyld_func_lookup(Emulator<?> emulator, String name, Pointer address);

}
