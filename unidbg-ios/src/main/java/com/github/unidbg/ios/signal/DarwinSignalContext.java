package com.github.unidbg.ios.signal;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.GuestFaultException;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.signal.AlternateStack;
import com.github.unidbg.signal.SignalContext;
import com.github.unidbg.thread.Task;
import com.sun.jna.Pointer;
import unicorn.Arm64Const;

/**
 * struct __darwin_ucontext64, with the struct __darwin_mcontext64 behind it
 */
class DarwinSignalContext extends SignalContext {

    private static final int MASK_OFFSET = 4;
    private static final int STACK_OFFSET = 8;
    private static final int SIZE_OFFSET = 40;
    private static final int POINTER_OFFSET = 48;
    private static final int REGISTERS_OFFSET = 56;

    /* struct __darwin_mcontext64 */
    private static final int ESR_OFFSET = 8; // behind far
    private static final int THREAD_STATE_OFFSET = 16;
    private static final int CPSR_OFFSET = THREAD_STATE_OFFSET + 33 * 8;
    private static final int NEON_STATE_OFFSET = CPSR_OFFSET + 8;
    private static final int FPSR_OFFSET = NEON_STATE_OFFSET + 32 * 16;
    private static final int REGISTERS_SIZE = FPSR_OFFSET + 16;

    private static final int SYNDROME_BRK = 0xf2000000; // EC and IL of ESR_EL1
    private static final int SYNDROME_UNKNOWN = 0x02000000;
    private static final int SYNDROME_BREAKPOINT = 0xc2000022;
    private static final int SYNDROME_WATCHPOINT = 0xd2000022;
    private static final int SYNDROME_WATCHPOINT_WRITE = SYNDROME_WATCHPOINT | 0x40;

    private final Signals signals;

    DarwinSignalContext(Emulator<?> emulator, Signals signals) {
        super(emulator, REGISTERS_SIZE);
        this.signals = signals;
        addGeneralRegisters64(THREAD_STATE_OFFSET);
        addInt(Arm64Const.UC_ARM64_REG_NZCV, CPSR_OFFSET);
        addVectors(Arm64Const.UC_ARM64_REG_Q0, NEON_STATE_OFFSET, 16);
        addInt(Arm64Const.UC_ARM64_REG_FPSR, FPSR_OFFSET);
        addInt(Arm64Const.UC_ARM64_REG_FPCR, FPSR_OFFSET + 4);
    }

    @Override
    protected int size() {
        return REGISTERS_OFFSET + REGISTERS_SIZE;
    }

    @Override
    protected Pointer getRegisters(Pointer context) {
        return context.getPointer(POINTER_OFFSET);
    }

    /**
     * The stack is the one of the handler, from the siginfo in front of the context on: it has a size when it is the
     * alternate stack, unless that was in use before.
     */
    private void fillStack(Pointer context, AlternateStack stack) {
        Pointer ss = context.share(STACK_OFFSET);
        long address = UnidbgPointer.nativeValue(context) - Signals.SIGINFO_SIZE;
        ss.setLong(0, address);
        if (stack != null && stack.contains(emulator.getContext().getStackPointer().peer)) {
            context.setInt(0, 1); // uc_onstack
            ss.setInt(16, Signals.SS_ONSTACK);
        } else if (stack != null && stack.contains(address)) {
            ss.setLong(8, stack.getSize());
        }
    }

    @Override
    protected void fill(Pointer context, long mask, AlternateStack stack, GuestFaultException fault) {
        context.setInt(MASK_OFFSET, (int) mask);
        fillStack(context, stack);
        context.setLong(SIZE_OFFSET, REGISTERS_SIZE);
        Pointer registers = context.share(REGISTERS_OFFSET);
        context.setPointer(POINTER_OFFSET, registers);
        if (fault != null) {
            switch (fault.getKind()) {
                case BREAKPOINT:
                    registers.setInt(ESR_OFFSET, SYNDROME_BRK | UnidbgPointer.pointer(emulator, fault.getAddress()).getInt(0) >> 5 & 0xffff);
                    break;
                case UNDEFINED:
                    registers.setInt(ESR_OFFSET, SYNDROME_UNKNOWN);
                    break;
                case HARDWARE_BREAKPOINT:
                    registers.setInt(ESR_OFFSET, SYNDROME_BREAKPOINT);
                    break;
                case WATCHPOINT:
                    registers.setLong(0, fault.getAddress());
                    registers.setInt(ESR_OFFSET, fault.getAccess() == EventMemHook.UnmappedType.Write ? SYNDROME_WATCHPOINT_WRITE : SYNDROME_WATCHPOINT);
                    break;
                default:
                    registers.setLong(0, fault.getAddress());
                    registers.setInt(ESR_OFFSET, getAccessSyndrome(fault));
                    break;
            }
        }
    }

    @Override
    protected void restoreThread(Pointer context, Task thread) {
        signals.setMask(thread, context.getInt(MASK_OFFSET) & 0xffffffffL);
    }

}
