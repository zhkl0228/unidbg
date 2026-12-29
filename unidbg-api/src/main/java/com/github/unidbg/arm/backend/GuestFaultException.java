package com.github.unidbg.arm.backend;

import java.util.Locale;

/**
 * An instruction of the guest that a CPU does not run: the kernel sends the thread a signal for it. The run has stopped at the
 * instruction, which has not changed a register.
 */
public class GuestFaultException extends BackendException {

    public enum Kind {
        /** An access to memory that is not there. */
        UNMAPPED,
        /** An access that the permissions of the memory do not allow. */
        DENIED,
        /** An access to an address that is not aligned as the instruction needs it. */
        UNALIGNED,
        /** A breakpoint instruction, such as of __builtin_trap(). */
        BREAKPOINT,
        /** An instruction that the guest has set a hardware breakpoint for. */
        HARDWARE_BREAKPOINT,
        /** An access to memory that the guest has set a watchpoint for. */
        WATCHPOINT,
        /** An instruction that the CPU does not know, or keeps from a program. */
        UNDEFINED,
        /** A system call that a filter of the guest traps. */
        SYSCALL
    }

    private final Kind kind;
    private final EventMemHook.UnmappedType access;
    private final long address;

    /**
     * @param access  null for an instruction that is no access
     * @param address of the access, else that of the instruction
     */
    public GuestFaultException(String message, Throwable cause, Kind kind, EventMemHook.UnmappedType access, long address) {
        super(message, cause);
        this.kind = kind;
        this.access = access;
        this.address = address;
    }

    /**
     * An access to memory that is not there, the run stopped at the instruction.
     */
    public static GuestFaultException unmapped(EventMemHook.UnmappedType access, long address, int size, long pc) {
        return new GuestFaultException("Invalid memory " + access.name().toLowerCase(Locale.ROOT) + ": address=0x" + Long.toHexString(address) +
                ", size=" + size + ", pc=0x" + Long.toHexString(pc), null, Kind.UNMAPPED, access, address);
    }

    /**
     * An access that the permissions of its page do not allow, which unicorn reports to no hook.
     */
    public static GuestFaultException denied(EventMemHook.UnmappedType access, long address, long pc) {
        return new GuestFaultException(describeDenied(access) + ": address=0x" + Long.toHexString(address) + ", pc=0x" + Long.toHexString(pc),
                null, Kind.DENIED, access, address);
    }

    public static GuestFaultException unaligned(EventMemHook.UnmappedType access, long address, long pc) {
        return new GuestFaultException("Unaligned memory access: address=0x" + Long.toHexString(address) + ", pc=0x" + Long.toHexString(pc),
                null, Kind.UNALIGNED, access, address);
    }

    /**
     * An instruction that the CPU does not know.
     */
    public static GuestFaultException undefined(Throwable cause, long pc) {
        return new GuestFaultException(cause.getMessage(), cause, Kind.UNDEFINED, null, pc);
    }

    /**
     * @return the fault for the guest, whose memory is there with permissions that do not allow the access
     */
    public GuestFaultException toDenied() {
        return new GuestFaultException(getMessage(), this, Kind.DENIED, access, address);
    }

    private static String describeDenied(EventMemHook.UnmappedType access) {
        switch (access) {
            case Read:
                return "Read from non-readable memory";
            case Write:
                return "Write to write-protected memory";
            default:
                return "Fetch from non-executable memory";
        }
    }

    public Kind getKind() {
        return kind;
    }

    public EventMemHook.UnmappedType getAccess() {
        return access;
    }

    public long getAddress() {
        return address;
    }

}
