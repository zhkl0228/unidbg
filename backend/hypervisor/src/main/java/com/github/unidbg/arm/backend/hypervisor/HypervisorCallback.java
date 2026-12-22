package com.github.unidbg.arm.backend.hypervisor;

public interface HypervisorCallback {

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
     * @return true to step on
     */
    boolean onCodeStep(long address);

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
    void handleUnknownException(int ec, long esr, long far, long virtualAddress);

}
