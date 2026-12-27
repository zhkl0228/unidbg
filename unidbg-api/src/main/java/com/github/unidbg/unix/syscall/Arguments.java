package com.github.unidbg.unix.syscall;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.MemoryAccessException;
import com.github.unidbg.pointer.UnidbgPointer;
import unicorn.Arm64Const;
import unicorn.ArmConst;

/**
 * The arguments of a system call, all of which are in registers. Those of a function are on the stack from the fifth on in
 * 32-bit code.
 */
public final class Arguments {

    private final Emulator<?> emulator;
    private final int firstRegister;

    public Arguments(Emulator<?> emulator) {
        this.emulator = emulator;
        this.firstRegister = emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_X0 : ArmConst.UC_ARM_REG_R0;
    }

    /**
     * @return never null: a call that gets none and needs it fails with EFAULT
     */
    public UnidbgPointer getPointer(int index) {
        UnidbgPointer pointer = getOptionalPointer(index);
        if (pointer == null) {
            throw new MemoryAccessException("argument " + index, 0, 0, null);
        }
        return pointer;
    }

    public UnidbgPointer getOptionalPointer(int index) {
        return UnidbgPointer.register(emulator, firstRegister + index);
    }

    /**
     * @param count how many structs the guest has there
     * @return null without any
     */
    public UnidbgPointer getArray(int index, int count) {
        return count == 0 ? null : getPointer(index);
    }

    /**
     * @return an unsigned one in 32-bit code
     */
    public long getLong(int index) {
        Number value = emulator.getBackend().reg_read(firstRegister + index);
        return emulator.is64Bit() ? value.longValue() : value.intValue() & 0xffffffffL;
    }

    public int getInt(int index) {
        return (int) getLong(index);
    }

    /**
     * @param index the one in 64-bit code
     * @param index32 the first of the two in 32-bit code
     * @return an argument that has 64 bits in 32-bit code too
     */
    public long getWide(int index, int index32) {
        return emulator.is64Bit() ? getLong(index) : getLong(index32) | getLong(index32 + 1) << 32;
    }

}
