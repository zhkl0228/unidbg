package com.github.unidbg.linux.signal;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.GuestFaultException;
import com.github.unidbg.signal.AlternateStack;
import com.sun.jna.Pointer;
import unicorn.ArmConst;

/**
 * struct compat_ucontext of arch/arm64/kernel/signal32.c: what a 64-bit kernel gives a 32-bit program
 */
class LinuxSignalContext32 extends LinuxSignalContext {

    private static final int REGISTERS_OFFSET = 20;

    /* struct compat_sigcontext */
    private static final int ERROR_CODE_OFFSET = 4;
    private static final int OLD_MASK_OFFSET = 8;
    private static final int GENERAL_REGISTERS_OFFSET = 12;
    private static final int PC_OFFSET = GENERAL_REGISTERS_OFFSET + 15 * 4;
    private static final int CPSR_OFFSET = PC_OFFSET + 4;
    private static final int FAULT_ADDRESS_OFFSET = CPSR_OFFSET + 4;

    private static final int MASK_OFFSET = REGISTERS_OFFSET + FAULT_ADDRESS_OFFSET + 4;
    private static final int VFP_OFFSET = MASK_OFFSET + 128; // uc_regspace, where the registers of the VFP come first
    private static final int VFP_SIZE = 288;
    private static final int VFP_MAGIC = 0x56465001;
    private static final int VFP_REGISTERS_OFFSET = VFP_OFFSET + 8;
    private static final int SIZE = VFP_OFFSET + 128 * 4;

    private static final int FSR_WRITE = 1 << 11;

    LinuxSignalContext32(Emulator<?> emulator, Signals signals) {
        super(emulator, SIZE - REGISTERS_OFFSET, signals);
        for (int i = 0; i <= 12; i++) {
            addInt(ArmConst.UC_ARM_REG_R0 + i, GENERAL_REGISTERS_OFFSET + i * 4);
        }
        addInt(ArmConst.UC_ARM_REG_SP, GENERAL_REGISTERS_OFFSET + 13 * 4);
        addInt(ArmConst.UC_ARM_REG_LR, GENERAL_REGISTERS_OFFSET + 14 * 4);
        addProgramCounter32(PC_OFFSET, CPSR_OFFSET);
        addVectors(ArmConst.UC_ARM_REG_D0, VFP_REGISTERS_OFFSET - REGISTERS_OFFSET, 8);
        addInt(ArmConst.UC_ARM_REG_FPSCR, VFP_REGISTERS_OFFSET - REGISTERS_OFFSET + 32 * 8);
    }

    @Override
    protected int size() {
        return SIZE;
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
        context.setInt(VFP_OFFSET, VFP_MAGIC);
        context.setInt(VFP_OFFSET + 4, VFP_SIZE);
        Pointer registers = getRegisters(context);
        registers.setInt(OLD_MASK_OFFSET, (int) mask);
        if (fault != null && fault.getAccess() != null) {
            registers.setInt(ERROR_CODE_OFFSET, fault.getAccess() == EventMemHook.UnmappedType.Write ? FSR_WRITE : 0);
            registers.setInt(FAULT_ADDRESS_OFFSET, (int) fault.getAddress());
        }
    }

}
