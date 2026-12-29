package com.github.unidbg.arm.backend.hypervisor;

public interface HypervisorCallback {

    int EC_UNKNOWN = 0x00; // an undefined instruction, at EL0
    /** SVC instruction execution in AArch64 state */
    int EC_AA64_SVC = 0x15;
    /** Trapped access to system register (MRS/MSR) */
    int EC_SYSTEMREGISTERTRAP = 0x18;
    /** Instruction Abort from a lower Exception level */
    int EC_INSNABORT = 0x20;
    /** Data Abort from a lower Exception level */
    int EC_DATAABORT = 0x24;
    /** Breakpoint exception from a lower Exception level */
    int EC_BREAKPOINT = 0x30;
    /** Software Step exception from a lower Exception level */
    int EC_SOFTWARESTEP = 0x32;
    /** Watchpoint exception from a lower Exception level */
    int EC_WATCHPOINT = 0x34;
    /** BRK instruction execution in AArch64 state */
    int EC_AA64_BKPT = 0x3c;

    /** ISV (Instruction Syndrome Valid) bit position in ESR_ELx */
    int ARM_EL_ISV_SHIFT = 24;
    int ARM_EL_ISV = (1 << ARM_EL_ISV_SHIFT);

    boolean handleException(long esr, long far, long elr, long spsr);

    /**
     * A step exception of the code hook that the native code takes on its own, in the window
     * {@link Hypervisor#set_step_window(long, long, long)} set: reports the instruction at the address, about to run.
     *
     * @return true to step on; false when the hook wrote the pc: the instruction does not run, and the Java side
     * cleared SPSR_EL1.SS for the one written to take its step exception first
     */
    boolean onCodeStep(long address);

    /**
     * Steps the guest recorded into the step ring since the last VM exit, handed over before that exit is handled:
     * the records [first, first + count) after the ring's control block page, in order with the accesses of
     * {@link #onRingAccess(int, int, long, int, long, boolean)}.
     *
     * @return true to go on
     */
    boolean onStepRing(int first, int count);

    /**
     * An access of a read / write hook's range the guest recorded into the step ring, decoded by the native code:
     * record holds the registers the instruction saw, slot is the hook's watchpoint. A write gives the value it
     * stores; a read the value it read when known, which is unless the instruction left the guest before its end.
     *
     * @return true to go on
     */
    boolean onRingAccess(int record, int slot, long address, int size, long value, boolean known);

    /**
     * An access of a read / write hook's range, which the native code decoded from the instruction a watchpoint
     * stopped, before it runs: the hook of watchpoint slot, the value a write stores.
     *
     * @return true to go on
     */
    boolean onMemoryAccess(int slot, long address, int size, long value);

    /**
     * A watched instruction the native code does not decode yet: its accesses go unreported.
     *
     * @return true to go on
     */
    boolean onUnknownAccess(long pc, int insn);

    /**
     * Somebody uses memory of {@link Hypervisor#mem_map_late(long, long, int)}, which gets its content by
     * {@link Hypervisor#mem_fill(long, byte[], int)} now.
     *
     * @param address in that memory
     */
    void onFirstUse(int file, long address);

    void handleUnknownException(int ec, long esr, long far, long virtualAddress);

}
