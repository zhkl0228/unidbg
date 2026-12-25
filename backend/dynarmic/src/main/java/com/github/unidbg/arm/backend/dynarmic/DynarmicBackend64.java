package com.github.unidbg.arm.backend.dynarmic;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.DynarmicBackend;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;

public class DynarmicBackend64 extends DynarmicBackend {

    private static final Logger log = LoggerFactory.getLogger(DynarmicBackend64.class);

    public DynarmicBackend64(Emulator<?> emulator, Dynarmic dynarmic) {
        super(emulator, dynarmic);
    }

    @Override
    public void callSVC(long pc, int swi) {
        if (log.isDebugEnabled()) {
            log.debug("callSVC pc=0x{}, swi={}", Long.toHexString(pc), swi);
        }
        if (pc == until) {
            emu_stop();
            return;
        }
        interruptHookNotifier.notifyCallSVC(this, ARMEmulator.EXCP_SWI, swi);
    }

    /**
     * The index of the register in a record of the step ring, and in what {@link Dynarmic#reg_read_batch64(long[])}
     * reads: a w register has that of its x register. -1 for any other register.
     */
    private static int registerIndex(int regId) {
        if (regId >= Arm64Const.UC_ARM64_REG_X0 && regId <= Arm64Const.UC_ARM64_REG_X28) {
            return regId - Arm64Const.UC_ARM64_REG_X0;
        }
        if (regId >= Arm64Const.UC_ARM64_REG_W0 && regId <= Arm64Const.UC_ARM64_REG_W30) {
            return regId - Arm64Const.UC_ARM64_REG_W0;
        }
        switch (regId) {
            case Arm64Const.UC_ARM64_REG_X29:
                return 29;
            case Arm64Const.UC_ARM64_REG_LR:
                return 30;
            case Arm64Const.UC_ARM64_REG_SP:
                return 31;
            case Arm64Const.UC_ARM64_REG_PC:
                return 32;
            case Arm64Const.UC_ARM64_REG_NZCV:
                return 33;
            default:
                return -1;
        }
    }

    private static long registerValue(int regId, long value) {
        return regId >= Arm64Const.UC_ARM64_REG_W0 && regId <= Arm64Const.UC_ARM64_REG_W30 ? value & 0xffffffffL : value;
    }

    /**
     * A register as the step being replayed saw it.
     */
    private long recordedRegister(int regId) {
        int index = registerIndex(regId);
        if (index < 0) {
            throw notRecorded(regId);
        }
        return registerValue(regId, recorded(index));
    }

    private IllegalStateException notRecorded(int regId) {
        return new IllegalStateException("A replayed step has x0-x30, sp, pc and nzcv only, not regId=" + regId + ": " + replayedPc());
    }

    /**
     * X0-X30, SP, PC and NZCV, as {@link #reg_read_batch(int[], long[])} last read them.
     */
    private final long[] registers = new long[Dynarmic.REGISTER_WORDS];

    /**
     * Reads those of X0-X30, SP, PC and NZCV with one native call, the others like {@link #reg_read(int)}.
     */
    @Override
    public void reg_read_batch(int[] regIds, long[] values) throws BackendException {
        boolean read = false;
        for (int i = 0; i < regIds.length; i++) {
            int regId = regIds[i];
            if (replaying()) {
                values[i] = recordedRegister(regId);
                continue;
            }
            int index = registerIndex(regId);
            if (index < 0) {
                values[i] = reg_read(regId).longValue();
                continue;
            }
            if (!read) {
                dynarmic.reg_read_batch64(registers);
                read = true;
            }
            values[i] = registerValue(regId, registers[index]);
        }
    }

    @Override
    public Number reg_read(int regId) throws BackendException {
        if (replaying()) {
            return recordedRegister(regId);
        }
        try {
            if (regId >= Arm64Const.UC_ARM64_REG_W0 && regId <= Arm64Const.UC_ARM64_REG_W30) { // The low half of the X register, as the trace reads it
                return dynarmic.reg_read64(regId - Arm64Const.UC_ARM64_REG_W0) & 0xffffffffL;
            }
            switch (regId) {
                case Arm64Const.UC_ARM64_REG_X0:
                case Arm64Const.UC_ARM64_REG_X1:
                case Arm64Const.UC_ARM64_REG_X2:
                case Arm64Const.UC_ARM64_REG_X3:
                case Arm64Const.UC_ARM64_REG_X4:
                case Arm64Const.UC_ARM64_REG_X5:
                case Arm64Const.UC_ARM64_REG_X6:
                case Arm64Const.UC_ARM64_REG_X7:
                case Arm64Const.UC_ARM64_REG_X8:
                case Arm64Const.UC_ARM64_REG_X9:
                case Arm64Const.UC_ARM64_REG_X10:
                case Arm64Const.UC_ARM64_REG_X11:
                case Arm64Const.UC_ARM64_REG_X12:
                case Arm64Const.UC_ARM64_REG_X13:
                case Arm64Const.UC_ARM64_REG_X14:
                case Arm64Const.UC_ARM64_REG_X15:
                case Arm64Const.UC_ARM64_REG_X16:
                case Arm64Const.UC_ARM64_REG_X17:
                case Arm64Const.UC_ARM64_REG_X18:
                case Arm64Const.UC_ARM64_REG_X19:
                case Arm64Const.UC_ARM64_REG_X20:
                case Arm64Const.UC_ARM64_REG_X21:
                case Arm64Const.UC_ARM64_REG_X22:
                case Arm64Const.UC_ARM64_REG_X23:
                case Arm64Const.UC_ARM64_REG_X24:
                case Arm64Const.UC_ARM64_REG_X25:
                case Arm64Const.UC_ARM64_REG_X26:
                case Arm64Const.UC_ARM64_REG_X27:
                case Arm64Const.UC_ARM64_REG_X28:
                    return dynarmic.reg_read64(regId - Arm64Const.UC_ARM64_REG_X0);
                case Arm64Const.UC_ARM64_REG_SP:
                    return dynarmic.reg_read_sp64();
                case Arm64Const.UC_ARM64_REG_X29:
                    return dynarmic.reg_read64(29);
                case Arm64Const.UC_ARM64_REG_LR:
                    return dynarmic.reg_read64(30);
                case Arm64Const.UC_ARM64_REG_PC:
                    return dynarmic.reg_read_pc64();
                case Arm64Const.UC_ARM64_REG_NZCV:
                    return dynarmic.reg_read_nzcv();
                case Arm64Const.UC_ARM64_REG_TPIDR_EL0:
                    return dynarmic.reg_read_tpidr_el0();
                case Arm64Const.UC_ARM64_REG_TPIDRRO_EL0:
                    return dynarmic.reg_read_tpidrro_el0();
                case Arm64Const.UC_ARM64_REG_FPSR:
                    return dynarmic.reg_read_fp(Dynarmic.FP_FPSR);
                case Arm64Const.UC_ARM64_REG_FPCR:
                    return dynarmic.reg_read_fp(Dynarmic.FP_FPCR);
                default:
                    throw new DynarmicException("regId=" + regId);
            }
        } catch (DynarmicException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void reg_write(int regId, Number value) throws BackendException {
        checkNotReplaying("regId=" + regId);
        try {
            switch (regId) {
                case Arm64Const.UC_ARM64_REG_X0:
                case Arm64Const.UC_ARM64_REG_X1:
                case Arm64Const.UC_ARM64_REG_X2:
                case Arm64Const.UC_ARM64_REG_X3:
                case Arm64Const.UC_ARM64_REG_X4:
                case Arm64Const.UC_ARM64_REG_X5:
                case Arm64Const.UC_ARM64_REG_X6:
                case Arm64Const.UC_ARM64_REG_X7:
                case Arm64Const.UC_ARM64_REG_X8:
                case Arm64Const.UC_ARM64_REG_X9:
                case Arm64Const.UC_ARM64_REG_X10:
                case Arm64Const.UC_ARM64_REG_X11:
                case Arm64Const.UC_ARM64_REG_X12:
                case Arm64Const.UC_ARM64_REG_X13:
                case Arm64Const.UC_ARM64_REG_X14:
                case Arm64Const.UC_ARM64_REG_X15:
                case Arm64Const.UC_ARM64_REG_X16:
                case Arm64Const.UC_ARM64_REG_X17:
                case Arm64Const.UC_ARM64_REG_X18:
                case Arm64Const.UC_ARM64_REG_X19:
                case Arm64Const.UC_ARM64_REG_X20:
                case Arm64Const.UC_ARM64_REG_X21:
                case Arm64Const.UC_ARM64_REG_X22:
                case Arm64Const.UC_ARM64_REG_X23:
                case Arm64Const.UC_ARM64_REG_X24:
                case Arm64Const.UC_ARM64_REG_X25:
                case Arm64Const.UC_ARM64_REG_X26:
                case Arm64Const.UC_ARM64_REG_X27:
                case Arm64Const.UC_ARM64_REG_X28:
                    dynarmic.reg_write64(regId - Arm64Const.UC_ARM64_REG_X0, value.longValue());
                    break;
                case Arm64Const.UC_ARM64_REG_SP:
                    dynarmic.reg_set_sp64(value.longValue());
                    break;
                case Arm64Const.UC_ARM64_REG_X29:
                    dynarmic.reg_write64(29, value.longValue());
                    break;
                case Arm64Const.UC_ARM64_REG_LR:
                    dynarmic.reg_write64(30, value.longValue());
                    break;
                case Arm64Const.UC_ARM64_REG_PC:
                    dynarmic.reg_write_pc(value.longValue());
                    break;
                case Arm64Const.UC_ARM64_REG_TPIDR_EL0:
                    dynarmic.reg_set_tpidr_el0(value.longValue());
                    break;
                case Arm64Const.UC_ARM64_REG_TPIDRRO_EL0:
                    dynarmic.reg_set_tpidrro_el0(value.longValue());
                    break;
                case Arm64Const.UC_ARM64_REG_NZCV:
                    dynarmic.reg_set_nzcv(value.longValue());
                    break;
                case Arm64Const.UC_ARM64_REG_FPSR:
                    dynarmic.reg_write_fp(Dynarmic.FP_FPSR, value.longValue());
                    break;
                case Arm64Const.UC_ARM64_REG_FPCR:
                    dynarmic.reg_write_fp(Dynarmic.FP_FPCR, value.longValue());
                    break;
                default:
                    throw new DynarmicException("regId=" + regId);
            }
        } catch (DynarmicException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public byte[] reg_read_vector(int regId) throws BackendException {
        if (replaying()) {
            throw notRecorded(regId);
        }
        try {
            if (regId >= Arm64Const.UC_ARM64_REG_Q0 && regId <= Arm64Const.UC_ARM64_REG_Q31) {
                return dynarmic.reg_read_vector(regId - Arm64Const.UC_ARM64_REG_Q0);
            } else {
                throw new UnsupportedOperationException("regId=" + regId);
            }
        } catch (DynarmicException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void reg_write_vector(int regId, byte[] vector) throws BackendException {
        checkNotReplaying("regId=" + regId);
        try {
            if (vector.length != 16) {
                throw new IllegalStateException("Invalid vector size");
            }

            if (regId >= Arm64Const.UC_ARM64_REG_Q0 && regId <= Arm64Const.UC_ARM64_REG_Q31) {
                dynarmic.reg_set_vector(regId - Arm64Const.UC_ARM64_REG_Q0, vector);
            } else {
                throw new UnsupportedOperationException("regId=" + regId);
            }
        } catch (DynarmicException e) {
            throw new BackendException(e);
        }
    }

    @Override
    protected byte[] addSoftBreakPoint(long address, boolean thumb) {
        return Arm64Svc.assembleBrk(0);
    }
}
