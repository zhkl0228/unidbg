package com.github.unidbg.signal;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.GuestFaultException;
import com.github.unidbg.thread.RunnableTask;
import com.github.unidbg.thread.Task;
import com.sun.jna.Pointer;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The struct ucontext that a handler gets, with the registers of the code that the signal interrupts: that goes on with
 * what the handler makes of them.
 */
public abstract class SignalContext {

    private interface Register {
        void save(Backend backend, Pointer registers);
        /** The handler has changed the register if its bytes are others than those that were saved. */
        void restore(Backend backend, Pointer registers, byte[] saved);
    }

    private static boolean isChanged(Pointer registers, byte[] saved, int offset, int size) {
        return !Arrays.equals(registers.getByteArray(offset, size), Arrays.copyOfRange(saved, offset, offset + size));
    }

    protected final Emulator<?> emulator;
    private final int registersSize;
    private final List<Register> registers = new ArrayList<>();

    /**
     * @param registersSize the size of the struct mcontext
     */
    protected SignalContext(Emulator<?> emulator, int registersSize) {
        this.emulator = emulator;
        this.registersSize = registersSize;
    }

    /**
     * @param offset in the struct mcontext
     */
    protected final void addLong(int regId, int offset) {
        registers.add(new Register() {
            @Override
            public void save(Backend backend, Pointer registers) {
                registers.setLong(offset, backend.reg_read(regId).longValue());
            }
            @Override
            public void restore(Backend backend, Pointer registers, byte[] saved) {
                if (isChanged(registers, saved, offset, 8)) {
                    backend.reg_write(regId, registers.getLong(offset));
                }
            }
        });
    }

    protected final void addInt(int regId, int offset) {
        registers.add(new Register() {
            @Override
            public void save(Backend backend, Pointer registers) {
                registers.setInt(offset, backend.reg_read(regId).intValue());
            }
            @Override
            public void restore(Backend backend, Pointer registers, byte[] saved) {
                if (isChanged(registers, saved, offset, 4)) {
                    backend.reg_write(regId, registers.getInt(offset));
                }
            }
        });
    }

    private static final int CPSR_T = 1 << 5;

    /**
     * The pc and the cpsr of 32-bit code, which has T for the pc.
     */
    protected final void addProgramCounter32(int pcOffset, int cpsrOffset) {
        registers.add(new Register() {
            @Override
            public void save(Backend backend, Pointer registers) {
                registers.setInt(pcOffset, backend.reg_read(ArmConst.UC_ARM_REG_PC).intValue() & ~1);
                registers.setInt(cpsrOffset, backend.reg_read(ArmConst.UC_ARM_REG_CPSR).intValue());
            }
            @Override
            public void restore(Backend backend, Pointer registers, byte[] saved) {
                if (isChanged(registers, saved, pcOffset, 4) || isChanged(registers, saved, cpsrOffset, 4)) {
                    int cpsr = registers.getInt(cpsrOffset);
                    int pc = registers.getInt(pcOffset);
                    backend.reg_write(ArmConst.UC_ARM_REG_PC, (cpsr & CPSR_T) != 0 ? pc | 1 : pc);
                    backend.reg_write(ArmConst.UC_ARM_REG_CPSR, cpsr); // last: the pc ends an IT block on some backends
                }
            }
        });
    }

    /**
     * @param size the bytes of each that the struct has, one after the other
     */
    protected final void addVectors(int firstRegId, int offset, int size) {
        for (int i = 0; i < 32; i++) {
            int regId = firstRegId + i;
            int vectorOffset = offset + i * size;
            registers.add(new Register() {
                @Override
                public void save(Backend backend, Pointer registers) {
                    registers.write(vectorOffset, backend.reg_read_vector(regId), 0, size);
                }
                @Override
                public void restore(Backend backend, Pointer registers, byte[] saved) {
                    if (isChanged(registers, saved, vectorOffset, size)) {
                        backend.reg_write_vector(regId, Arrays.copyOf(registers.getByteArray(vectorOffset, size), 16));
                    }
                }
            });
        }
    }

    /**
     * The registers x0 to pc, one after the other as every system has them.
     */
    protected final void addGeneralRegisters64(int offset) {
        for (int i = 0; i <= 28; i++) {
            addLong(Arm64Const.UC_ARM64_REG_X0 + i, offset + i * 8);
        }
        addLong(Arm64Const.UC_ARM64_REG_FP, offset + 29 * 8);
        addLong(Arm64Const.UC_ARM64_REG_LR, offset + 30 * 8);
        addLong(Arm64Const.UC_ARM64_REG_SP, offset + 31 * 8);
        addLong(Arm64Const.UC_ARM64_REG_PC, offset + 32 * 8);
    }

    /**
     * @return the size of the struct ucontext, with the struct mcontext
     */
    protected abstract int size();

    /**
     * @return the struct mcontext of a struct ucontext
     */
    protected abstract Pointer getRegisters(Pointer context);

    /**
     * Fills what is not a register.
     *
     * @param context zeros so far
     * @param mask    the signals that the thread blocks after the handler
     * @param stack   null without one
     * @param fault   null for a signal that something else is the reason of
     */
    protected abstract void fill(Pointer context, long mask, AlternateStack stack, GuestFaultException fault);

    /**
     * Takes over for the thread what the handler returns with.
     */
    protected abstract void restoreThread(Pointer context, Task thread);

    private byte[] saved;

    /**
     * Fills the struct ucontext for a signal that interrupts the code whose registers the backend has.
     */
    final void save(Pointer context, long mask, AlternateStack stack, GuestFaultException fault) {
        fill(context, mask, stack, fault);
        Pointer pointer = getRegisters(context);
        for (Register register : registers) {
            register.save(emulator.getBackend(), pointer);
        }
        saved = pointer.getByteArray(0, registersSize);
    }

    /**
     * The handler has returned.
     *
     * @param interrupted the code that goes on
     */
    final void restore(Pointer context, RunnableTask interrupted) {
        Pointer pointer = getRegisters(context);
        if (isChanged(pointer, saved, 0, registersSize)) {
            interrupted.restoreContext(emulator);
            for (Register register : registers) {
                register.restore(emulator.getBackend(), pointer, saved);
            }
            interrupted.saveContext(emulator);
        }
    }

    private static final int SYNDROME_INSTRUCTION = 0x82000000; // EC and IL of ESR_EL1
    private static final int SYNDROME_DATA = 0x92000000;
    private static final int SYNDROME_PC = 0x8a000000;
    private static final int SYNDROME_WRITE = 0x40;
    private static final int SYNDROME_TRANSLATION = 0x07; // of level 3
    private static final int SYNDROME_PERMISSION = 0x0f;
    private static final int SYNDROME_ALIGNMENT = 0x21;

    /**
     * @return the ESR_EL1 of an access that faults
     */
    protected static int getAccessSyndrome(GuestFaultException fault) {
        switch (fault.getAccess()) {
            case Read:
                return SYNDROME_DATA | getFaultStatus(fault);
            case Write:
                return SYNDROME_DATA | SYNDROME_WRITE | getFaultStatus(fault);
            default:
                return fault.getKind() == GuestFaultException.Kind.UNALIGNED ? SYNDROME_PC : SYNDROME_INSTRUCTION | getFaultStatus(fault);
        }
    }

    private static int getFaultStatus(GuestFaultException fault) {
        switch (fault.getKind()) {
            case UNMAPPED:
                return SYNDROME_TRANSLATION;
            case DENIED: // a page that is not to be read is not there for the CPU
                return fault.getAccess() == EventMemHook.UnmappedType.Read ? SYNDROME_TRANSLATION : SYNDROME_PERMISSION;
            default:
                return SYNDROME_ALIGNMENT;
        }
    }

}
