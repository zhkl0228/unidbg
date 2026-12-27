package com.github.unidbg.arm.backend;

/**
 * Java reads or writes memory that the guest has not mapped, such as that of a pointer which it gives a system call.
 */
public class MemoryAccessException extends BackendException {

    public MemoryAccessException(String what, long address, long size, Throwable cause) {
        super(what + " address=0x" + Long.toHexString(address) + ", size=" + size, cause);
    }

}
