package com.github.unidbg.linux.signal;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.GuestFaultException;
import com.github.unidbg.signal.AlternateStack;
import com.sun.jna.Pointer;
import unicorn.Arm64Const;

/**
 * struct ucontext and struct sigcontext of arch/arm64/include/uapi/asm
 */
class LinuxSignalContext64 extends LinuxSignalContext {

    private static final int MASK_OFFSET = 40;
    private static final int REGISTERS_OFFSET = 176;

    /* struct sigcontext */
    private static final int GENERAL_REGISTERS_OFFSET = 8; // behind fault_address
    private static final int PSTATE_OFFSET = 272;
    private static final int RECORDS_OFFSET = 288;
    private static final int REGISTERS_SIZE = RECORDS_OFFSET + 4096;

    private static final int FPSIMD_MAGIC = 0x46508001;
    private static final int FPSIMD_SIZE = 528;
    private static final int ESR_MAGIC = 0x45535201;
    private static final int ESR_SIZE = 16;

    LinuxSignalContext64(Emulator<?> emulator, Signals signals) {
        super(emulator, REGISTERS_SIZE, signals);
        addGeneralRegisters64(GENERAL_REGISTERS_OFFSET);
        addLong(Arm64Const.UC_ARM64_REG_NZCV, PSTATE_OFFSET);
        addInt(Arm64Const.UC_ARM64_REG_FPSR, RECORDS_OFFSET + 8);
        addInt(Arm64Const.UC_ARM64_REG_FPCR, RECORDS_OFFSET + 12);
        addVectors(Arm64Const.UC_ARM64_REG_Q0, RECORDS_OFFSET + 16, 16);
    }

    @Override
    protected int size() {
        return REGISTERS_OFFSET + REGISTERS_SIZE;
    }

    @Override
    int getMaskOffset() {
        return MASK_OFFSET;
    }

    @Override
    protected Pointer getRegisters(Pointer context) {
        return context.share(REGISTERS_OFFSET);
    }

    @Override
    protected void fill(Pointer context, long mask, AlternateStack stack, GuestFaultException fault) {
        fillThread(context, mask, stack);
        Pointer records = getRegisters(context).share(RECORDS_OFFSET);
        records.setInt(0, FPSIMD_MAGIC);
        records.setInt(4, FPSIMD_SIZE);
        if (fault != null && fault.getAccess() != null && fault.getKind() != GuestFaultException.Kind.WATCHPOINT) {
            getRegisters(context).setLong(0, fault.getAddress());
            records.setInt(FPSIMD_SIZE, ESR_MAGIC);
            records.setInt(FPSIMD_SIZE + 4, ESR_SIZE);
            records.setLong(FPSIMD_SIZE + 8, getAccessSyndrome(fault) & 0xffffffffL);
        }
    }

}
