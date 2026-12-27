package com.github.unidbg.linux.syscall;

import com.github.unidbg.arm.backend.GuestFaultException;

/**
 * A filter that the guest gave itself with seccomp has a system call send SIGSYS.
 */
public final class TrappedSyscallException extends GuestFaultException {

    private final int number;
    private final int arch;
    private final int data;

    /**
     * @param arch    one of the AUDIT_ARCH_ constants
     * @param data    that the filter gives with the action
     * @param address behind the instruction
     */
    TrappedSyscallException(int number, int arch, int data, long address) {
        super("A filter of the guest traps the system call " + number + " at 0x" + Long.toHexString(address), null, Kind.SYSCALL, null, address);
        this.number = number;
        this.arch = arch;
        this.data = data;
    }

    public int getNumber() {
        return number;
    }

    public int getArch() {
        return arch;
    }

    public int getData() {
        return data;
    }

}
