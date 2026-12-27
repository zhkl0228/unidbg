package com.github.unidbg.spi;

import com.github.unidbg.Emulator;

public abstract class InitFunction {

    protected final long load_base;
    protected final String libName;
    protected final long address;

    public InitFunction(long load_base, String libName, long address) {
        this.load_base = load_base;
        this.libName = libName;
        this.address = address;
    }

    /**
     * @return 0 when there is none to call
     */
    public abstract long getAddress();

    public abstract long call(Emulator<?> emulator);

}
