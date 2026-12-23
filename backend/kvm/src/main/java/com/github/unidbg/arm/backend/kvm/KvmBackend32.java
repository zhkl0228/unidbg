package com.github.unidbg.arm.backend.kvm;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.DebugHook;
import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.KvmBackend;
import keystone.Keystone;
import keystone.KeystoneArchitecture;
import keystone.KeystoneEncoded;
import keystone.KeystoneMode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.ArmConst;

public class KvmBackend32 extends KvmBackend {

    private static final Logger log = LoggerFactory.getLogger(KvmBackend32.class);

    private static final int EC_AA32_SVC = 0x11;
    private static final int EC_AA32_BKPT = 0x38;

    private final AlignmentFixup alignmentFixup;

    public KvmBackend32(Emulator<?> emulator, Kvm kvm) throws BackendException {
        super(emulator, kvm);
        this.alignmentFixup = new AlignmentFixup(kvm, tables, new AlignmentFixup.Faults() {
            @Override
            public void notifyUnmapped(EventMemHook.UnmappedType type, long address, int size, long value) {
                KvmBackend32.this.notifyUnmapped(type, address, size, value);
            }
            @Override
            public KvmException invalidAccess(EventMemHook.UnmappedType type, long address, int size, long pc) {
                return KvmBackend.invalidAccess(type, address, size, pc);
            }
            @Override
            public KvmException deniedAccess(EventMemHook.UnmappedType type, long address, long pc) {
                return KvmBackend.deniedAccess(type, address, pc);
            }
        });
    }

    @Override
    protected int getSynchronousVector() {
        return 0x600; // lower EL using AArch32
    }

    @Override
    public boolean handleException(long esr, long far, long elr, long spsr, long pc) {
        int ec = (int) ((esr >> 26) & 0x3f);
        if (log.isDebugEnabled()) {
            log.debug("handleException syndrome=0x{}, far=0x{}, elr=0x{}, ec=0x{}, pc=0x{}", Long.toHexString(esr), Long.toHexString(far), Long.toHexString(elr), Integer.toHexString(ec), Long.toHexString(pc));
        }

        switch (ec) {
            case EC_AA32_SVC: {
                int swi = (int) (esr & 0xffff);
                callSVC(elr, swi);
                return true;
            }
            case EC_AA32_BKPT: {
                int bkpt = (int) (esr & 0xffff);
                interruptHookNotifier.notifyCallSVC(this, ARMEmulator.EXCP_BKPT, bkpt);
                return true;
            }
            case EC_UNKNOWN: // unicorn reports an undefined instruction as EXCP_UDEF, which the handler throws for
                interruptHookNotifier.notifyCallSVC(this, ARMEmulator.EXCP_UDEF, 0);
                return true;
            case EC_DATAABORT:
                if ((esr & 0x3f) == FSC_ALIGNMENT && alignmentFixup.run()) {
                    return true;
                }
                throw handleAbort(ec, esr, far);
            case EC_INSNABORT:
                throw handleAbort(ec, esr, far);
            default:
                throw new UnsupportedOperationException("handleException ec=0x" + Integer.toHexString(ec) + ", esr=0x" + Long.toHexString(esr) +
                        ", far=0x" + Long.toHexString(far) + ", pc=0x" + Long.toHexString(elr));
        }
    }

    @Override
    public void switchUserMode() {
    }

    @Override
    public void enableVFP() {
        enableVFP(false);
    }

    @Override
    public Number reg_read(int regId) throws BackendException {
        try {
            switch (regId) {
                case ArmConst.UC_ARM_REG_R0:
                case ArmConst.UC_ARM_REG_R1:
                case ArmConst.UC_ARM_REG_R2:
                case ArmConst.UC_ARM_REG_R3:
                case ArmConst.UC_ARM_REG_R4:
                case ArmConst.UC_ARM_REG_R5:
                case ArmConst.UC_ARM_REG_R6:
                case ArmConst.UC_ARM_REG_R7:
                case ArmConst.UC_ARM_REG_R8:
                case ArmConst.UC_ARM_REG_R9:
                case ArmConst.UC_ARM_REG_R10:
                case ArmConst.UC_ARM_REG_R11:
                case ArmConst.UC_ARM_REG_R12:
                    return (int) (kvm.reg_read64(regId - ArmConst.UC_ARM_REG_R0) & 0xffffffffL);
                case ArmConst.UC_ARM_REG_SP:
                    return (int) (kvm.reg_read64(13) & 0xffffffffL);
                case ArmConst.UC_ARM_REG_LR:
                    return (int) (kvm.reg_read64(14) & 0xffffffffL);
                case ArmConst.UC_ARM_REG_PC:
                    return (int) (kvm.reg_read_pc64() & 0xffffffffL);
                case ArmConst.UC_ARM_REG_CPSR:
                    return kvm.reg_read_nzcv();
                case ArmConst.UC_ARM_REG_C1_C0_2:
                    return kvm.reg_read_cpacr_el1();
                default:
                    throw new KvmException("regId=" + regId);
            }
        } catch (KvmException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void reg_write(int regId, Number value) throws BackendException {
        try {
            switch (regId) {
                case ArmConst.UC_ARM_REG_R0:
                case ArmConst.UC_ARM_REG_R1:
                case ArmConst.UC_ARM_REG_R2:
                case ArmConst.UC_ARM_REG_R3:
                case ArmConst.UC_ARM_REG_R4:
                case ArmConst.UC_ARM_REG_R5:
                case ArmConst.UC_ARM_REG_R6:
                case ArmConst.UC_ARM_REG_R7:
                case ArmConst.UC_ARM_REG_R8:
                case ArmConst.UC_ARM_REG_R9:
                case ArmConst.UC_ARM_REG_R10:
                case ArmConst.UC_ARM_REG_R11:
                case ArmConst.UC_ARM_REG_R12:
                    kvm.reg_write64(regId - ArmConst.UC_ARM_REG_R0, value.longValue() & 0xffffffffL);
                    break;
                case ArmConst.UC_ARM_REG_SP:
                    kvm.reg_write64(13, value.longValue() & 0xffffffffL);
                    break;
                case ArmConst.UC_ARM_REG_LR:
                    kvm.reg_write64(14, value.longValue() & 0xffffffffL);
                    break;
                case ArmConst.UC_ARM_REG_FPEXC:
                    kvm.reg_set_fpexc(value.longValue() & 0xffffffffL);
                    break;
                case ArmConst.UC_ARM_REG_C13_C0_3:
                    kvm.reg_set_tpidrro_el0(value.longValue() & 0xffffffffL);
                    break;
                case ArmConst.UC_ARM_REG_C1_C0_2:
                    kvm.reg_set_cpacr_el1(value.longValue());
                    break;
                case ArmConst.UC_ARM_REG_CPSR:
                    kvm.reg_set_nzcv(value.longValue() & 0xffffffffL);
                    break;
                default:
                    throw new KvmException("regId=" + regId);
            }
        } catch (KvmException e) {
            throw new BackendException(e);
        }
    }

    /**
     * Dn in the first 8 bytes of 16, the others 0, as unicorn gives it: D(2n) and D(2n+1) are the halves of Vn.
     */
    @Override
    public byte[] reg_read_vector(int regId) throws BackendException {
        checkVectorRegId(regId, false);
        int d = regId - ArmConst.UC_ARM_REG_D0;
        try {
            byte[] v = kvm.reg_read_vector(d >> 1);
            byte[] vector = new byte[16];
            System.arraycopy(v, (d & 1) * 8, vector, 0, 8);
            return vector;
        } catch (KvmException e) {
            throw new BackendException(e);
        }
    }

    /**
     * Dn from the first 8 bytes of the 16 of vector, as unicorn takes it.
     */
    @Override
    public void reg_write_vector(int regId, byte[] vector) throws BackendException {
        if (vector.length != 16) {
            throw new IllegalStateException("Invalid vector size");
        }
        checkVectorRegId(regId, false);
        int d = regId - ArmConst.UC_ARM_REG_D0;
        try {
            byte[] v = kvm.reg_read_vector(d >> 1);
            System.arraycopy(vector, 0, v, (d & 1) * 8, 8);
            kvm.reg_write_vector(d >> 1, v);
        } catch (KvmException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void debugger_add(DebugHook callback, long begin, long end, Object user_data) throws BackendException {
    }

    @Override
    protected byte[] addSoftBreakPoint(long address, int svcNumber, boolean thumb) {
        try (Keystone keystone = new Keystone(KeystoneArchitecture.Arm, thumb ? KeystoneMode.ArmThumb : KeystoneMode.Arm)) {
            KeystoneEncoded encoded = keystone.assemble("bkpt #" + svcNumber);
            return encoded.getMachineCode();
        }
    }

}
