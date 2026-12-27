package com.github.unidbg.signal;

/**
 * The stack that a thread gave with sigaltstack, for the handlers that are to run on it.
 */
public final class AlternateStack {

    private final long address;
    private final long size;

    public AlternateStack(long address, long size) {
        this.address = address;
        this.size = size;
    }

    public long getAddress() {
        return address;
    }

    public long getSize() {
        return size;
    }

    /**
     * @param sp a stack pointer, which is at the end of the stack while nothing is on it
     */
    public boolean contains(long sp) {
        return sp > address && sp - address <= size;
    }

}
