package com.github.unidbg.unix;

import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.pointer.UnidbgPointer;
import unicorn.Arm64Const;
import unicorn.ArmConst;

/**
 * An LDXR, an LDREX or an atomic instruction like CAS, of an address that is not aligned: unicorn tells of the abort only
 * that there is one, the instruction has the address. The stores that go with the loads fail without an access.
 */
class UnalignedExclusive {

    static long getAddress64(Backend backend, UnidbgPointer pc) {
        return readRegister64(backend, pc.getInt(0) >> 5 & 0x1f);
    }

    static long getAddress32(Backend backend, UnidbgPointer pc) {
        if (!ARM.isThumb(backend)) {
            return readRegister32(backend, pc.getInt(0) >> 16 & 0xf);
        }
        int first = pc.getShort(0);
        long base = readRegister32(backend, first & 0xf);
        boolean word = (first & 0xfff0) == 0xe850; // the only one with an offset
        return word ? base + (pc.getShort(2) & 0xff) * 4 : base;
    }

    private static long readRegister64(Backend backend, int number) {
        switch (number) {
            case 29:
                return backend.reg_read(Arm64Const.UC_ARM64_REG_FP).longValue();
            case 30:
                return backend.reg_read(Arm64Const.UC_ARM64_REG_LR).longValue();
            case 31:
                return backend.reg_read(Arm64Const.UC_ARM64_REG_SP).longValue();
            default:
                return backend.reg_read(Arm64Const.UC_ARM64_REG_X0 + number).longValue();
        }
    }

    private static long readRegister32(Backend backend, int number) {
        int value;
        switch (number) {
            case 13:
                value = backend.reg_read(ArmConst.UC_ARM_REG_SP).intValue();
                break;
            case 14:
                value = backend.reg_read(ArmConst.UC_ARM_REG_LR).intValue();
                break;
            default:
                value = backend.reg_read(ArmConst.UC_ARM_REG_R0 + number).intValue();
                break;
        }
        return value & 0xffffffffL;
    }

}
