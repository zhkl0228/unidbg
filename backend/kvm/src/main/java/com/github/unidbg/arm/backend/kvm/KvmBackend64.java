package com.github.unidbg.arm.backend.kvm;

import com.github.unidbg.Emulator;
import com.github.unidbg.Family;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.KvmBackend;
import unicorn.Arm64Const;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

public class KvmBackend64 extends KvmBackend {

    private static final int EC_AA64_BKPT = 0x3c;

    private static final long DARWIN_KERNEL_BASE = 0xffffff80001f0000L;

    /**
     * The flags of the pstate of EL0 in SPSR_EL1, which also holds its mode and its masks.
     */
    private static final long NZCV_MASK = 0xf0000000L;

    public KvmBackend64(Emulator<?> emulator, Kvm kvm) throws BackendException {
        super(emulator, kvm);

        if (emulator.getFamily() == Family.iOS) {
            kvm.enable_comm_page();
        }
    }

    @Override
    protected boolean stepsCode() {
        return true;
    }

    /**
     * The exclusive monitor, which the step exceptions clear, as the last load-exclusive set it: its address, -1 for
     * none, size and the bytes it read.
     */
    private long exclusiveAddress = -1;
    private int exclusiveSize;
    private byte[] exclusiveValue;

    /**
     * A stepped store-exclusive would always fail, the monitor cleared by the step exception after its load-exclusive,
     * and an LDXR / STXR loop retry forever: like unicorn, the monitor is kept here instead. A load-exclusive runs and
     * sets it to its address, its size and the bytes there; CLREX runs and clears it; a store-exclusive is done here, when
     * it stores what the monitor holds, the address and size of the load-exclusive and the bytes still there, and
     * skipped. One that faults runs, and faults.
     */
    @Override
    protected void stepInstruction(long pc) {
        if (!tables.isMapped(pc)) { // the fetch faults
            kvm.set_spsr_ss(true);
            return;
        }
        int insn = ByteBuffer.wrap(kvm.mem_read(pc, 4)).order(ByteOrder.LITTLE_ENDIAN).getInt(); // a breakpoint as it is
        if ((insn & 0x3f800000) == 0x08000000) { // load / store exclusive
            int rn = (insn >>> 5) & 0x1f;
            long address = rn == 31 ? kvm.reg_read_sp64() : kvm.reg_read64(rn);
            int unit = 1 << (insn >>> 30);
            boolean pair = (insn & (1 << 21)) != 0;
            int size = pair ? unit * 2 : unit;
            boolean aligned = (address & (size - 1)) == 0;
            if ((insn & (1 << 22)) != 0) { // load
                exclusiveAddress = -1;
                if (aligned && !tables.denies(address, false)) {
                    exclusiveAddress = address;
                    exclusiveSize = size;
                    exclusiveValue = kvm.mem_read(address, size);
                }
                kvm.set_spsr_ss(true);
                return;
            }
            if (!aligned || tables.denies(address, true)) {
                exclusiveAddress = -1;
                kvm.set_spsr_ss(true);
                return;
            }
            boolean success = address == exclusiveAddress && size == exclusiveSize && Arrays.equals(kvm.mem_read(address, size), exclusiveValue);
            exclusiveAddress = -1;
            if (success) {
                ByteBuffer data = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
                data.putLong(xzr(insn & 0x1f));
                if (pair) {
                    data.position(unit);
                    data.putLong(xzr((insn >>> 10) & 0x1f));
                }
                kvm.mem_write(address, Arrays.copyOf(data.array(), size));
            }
            int rs = (insn >>> 16) & 0x1f;
            if (rs != 31) {
                kvm.reg_write64(rs, success ? 0 : 1);
            }
            kvm.reg_set_pc64(pc + 4);
            kvm.set_spsr_ss(false); // the step exception of the next instruction comes first
            return;
        }
        if ((insn & 0xfffff0ff) == 0xd503305f) { // CLREX
            exclusiveAddress = -1;
        }
        kvm.set_spsr_ss(true);
    }

    /**
     * X0 to X30, and the zero register for 31.
     */
    private long xzr(int n) {
        return n == 31 ? 0 : kvm.reg_read64(n);
    }

    @Override
    protected boolean handleSyndrome(int ec, long esr, long far, long elr) {
        switch (ec) {
            case EC_AA64_SVC: {
                int swi = (int) (esr & 0xffff);
                callSVC(elr, swi);
                return true;
            }
            case EC_AA64_BKPT: {
                boolean lifted = liftBreakPoint(elr);
                int bkpt = (int) (esr & 0xffff);
                interruptHookNotifier.notifyCallSVC(this, ARMEmulator.EXCP_BKPT, bkpt);
                if (lifted) {
                    rearmAfterStep();
                }
                return true;
            }
            case EC_UNKNOWN: // unicorn reports an undefined instruction as EXCP_UDEF, which the handler throws for
                interruptHookNotifier.notifyCallSVC(this, ARMEmulator.EXCP_UDEF, 0);
                return true;
            case EC_INSNABORT:
            case EC_DATAABORT:
                throw handleAbort(ec, esr, far);
            default:
                throw new UnsupportedOperationException("handleException ec=0x" + Integer.toHexString(ec) + ", esr=0x" + Long.toHexString(esr) +
                        ", far=0x" + Long.toHexString(far) + ", pc=0x" + Long.toHexString(elr));
        }
    }

    @Override
    public void mem_map(long address, long size, int perms) throws BackendException {
        if (address == DARWIN_KERNEL_BASE) {
            throw new BackendException();
        }

        super.mem_map(address, size, perms);
    }

    @Override
    public void switchUserMode() {
    }

    @Override
    public void enableVFP() {
        enableVFP(true);
    }

    @Override
    public Number reg_read(int regId) throws BackendException {
        if (replaying()) {
            return recordedRegister(regId);
        }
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
                    return kvm.reg_read64(regId - Arm64Const.UC_ARM64_REG_X0);
                case Arm64Const.UC_ARM64_REG_W0:
                case Arm64Const.UC_ARM64_REG_W1:
                case Arm64Const.UC_ARM64_REG_W2:
                case Arm64Const.UC_ARM64_REG_W3:
                case Arm64Const.UC_ARM64_REG_W4:
                case Arm64Const.UC_ARM64_REG_W5:
                case Arm64Const.UC_ARM64_REG_W6:
                case Arm64Const.UC_ARM64_REG_W7:
                case Arm64Const.UC_ARM64_REG_W8:
                case Arm64Const.UC_ARM64_REG_W9:
                case Arm64Const.UC_ARM64_REG_W10:
                case Arm64Const.UC_ARM64_REG_W11:
                case Arm64Const.UC_ARM64_REG_W12:
                case Arm64Const.UC_ARM64_REG_W13:
                case Arm64Const.UC_ARM64_REG_W14:
                case Arm64Const.UC_ARM64_REG_W15:
                case Arm64Const.UC_ARM64_REG_W16:
                case Arm64Const.UC_ARM64_REG_W17:
                case Arm64Const.UC_ARM64_REG_W18:
                case Arm64Const.UC_ARM64_REG_W19:
                case Arm64Const.UC_ARM64_REG_W20:
                case Arm64Const.UC_ARM64_REG_W21:
                case Arm64Const.UC_ARM64_REG_W22:
                case Arm64Const.UC_ARM64_REG_W23:
                case Arm64Const.UC_ARM64_REG_W24:
                case Arm64Const.UC_ARM64_REG_W25:
                case Arm64Const.UC_ARM64_REG_W26:
                case Arm64Const.UC_ARM64_REG_W27:
                case Arm64Const.UC_ARM64_REG_W28:
                case Arm64Const.UC_ARM64_REG_W29:
                case Arm64Const.UC_ARM64_REG_W30:
                    return (int) (kvm.reg_read64(regId - Arm64Const.UC_ARM64_REG_W0) & 0xffffffffL);
                case Arm64Const.UC_ARM64_REG_CPACR_EL1:
                    return kvm.reg_read_cpacr_el1();
                case Arm64Const.UC_ARM64_REG_SP:
                    return kvm.reg_read_sp64();
                case Arm64Const.UC_ARM64_REG_PC:
                    return kvm.reg_read_pc64();
                case Arm64Const.UC_ARM64_REG_FP:
                    return kvm.reg_read64(29);
                case Arm64Const.UC_ARM64_REG_LR:
                    return kvm.reg_read64(30);
                case Arm64Const.UC_ARM64_REG_NZCV:
                    return kvm.reg_read_nzcv() & NZCV_MASK;
                default:
                    throw new KvmException("regId=" + regId);
            }
        } catch (KvmException e) {
            throw new BackendException(e);
        }
    }

    /**
     * A register of the step being replayed: x0-x30, w0-w30, sp, pc and nzcv, which the records hold.
     */
    private Number recordedRegister(int regId) {
        if (regId >= Arm64Const.UC_ARM64_REG_X0 && regId <= Arm64Const.UC_ARM64_REG_X28) {
            return recorded(regId - Arm64Const.UC_ARM64_REG_X0);
        }
        if (regId >= Arm64Const.UC_ARM64_REG_W0 && regId <= Arm64Const.UC_ARM64_REG_W30) {
            return (int) recorded(regId - Arm64Const.UC_ARM64_REG_W0);
        }
        switch (regId) {
            case Arm64Const.UC_ARM64_REG_FP:
                return recorded(29);
            case Arm64Const.UC_ARM64_REG_LR:
                return recorded(30);
            case Arm64Const.UC_ARM64_REG_SP:
                return recorded(31);
            case Arm64Const.UC_ARM64_REG_PC:
                return recorded(32);
            case Arm64Const.UC_ARM64_REG_NZCV:
                return recorded(33) & NZCV_MASK;
            default:
                throw new IllegalStateException("A replayed step reads only x0-x30, w0-w30, sp, pc and nzcv, regId=" + regId + ": " + replayedPc());
        }
    }

    @Override
    public void reg_write(int regId, Number value) throws BackendException {
        checkNotReplaying("reg_write regId=" + regId);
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
                    kvm.reg_write64(regId - Arm64Const.UC_ARM64_REG_X0, value.longValue());
                    break;
                case Arm64Const.UC_ARM64_REG_W0:
                case Arm64Const.UC_ARM64_REG_W1:
                case Arm64Const.UC_ARM64_REG_W2:
                case Arm64Const.UC_ARM64_REG_W3:
                case Arm64Const.UC_ARM64_REG_W4:
                case Arm64Const.UC_ARM64_REG_W5:
                case Arm64Const.UC_ARM64_REG_W6:
                case Arm64Const.UC_ARM64_REG_W7:
                case Arm64Const.UC_ARM64_REG_W8:
                case Arm64Const.UC_ARM64_REG_W9:
                case Arm64Const.UC_ARM64_REG_W10:
                case Arm64Const.UC_ARM64_REG_W11:
                case Arm64Const.UC_ARM64_REG_W12:
                case Arm64Const.UC_ARM64_REG_W13:
                case Arm64Const.UC_ARM64_REG_W14:
                case Arm64Const.UC_ARM64_REG_W15:
                case Arm64Const.UC_ARM64_REG_W16:
                case Arm64Const.UC_ARM64_REG_W17:
                case Arm64Const.UC_ARM64_REG_W18:
                case Arm64Const.UC_ARM64_REG_W19:
                case Arm64Const.UC_ARM64_REG_W20:
                case Arm64Const.UC_ARM64_REG_W21:
                case Arm64Const.UC_ARM64_REG_W22:
                case Arm64Const.UC_ARM64_REG_W23:
                case Arm64Const.UC_ARM64_REG_W24:
                case Arm64Const.UC_ARM64_REG_W25:
                case Arm64Const.UC_ARM64_REG_W26:
                case Arm64Const.UC_ARM64_REG_W27:
                case Arm64Const.UC_ARM64_REG_W28:
                case Arm64Const.UC_ARM64_REG_W29:
                case Arm64Const.UC_ARM64_REG_W30:
                    kvm.reg_write64(regId - Arm64Const.UC_ARM64_REG_W0, value.longValue());
                    break;
                case Arm64Const.UC_ARM64_REG_CPACR_EL1:
                    kvm.reg_set_cpacr_el1(value.longValue());
                    break;
                case Arm64Const.UC_ARM64_REG_SP:
                    kvm.reg_set_sp64(value.longValue());
                    break;
                case Arm64Const.UC_ARM64_REG_X29:
                    kvm.reg_write64(29, value.longValue());
                    break;
                case Arm64Const.UC_ARM64_REG_TPIDR_EL0:
                    kvm.reg_set_tpidr_el0(value.longValue());
                    break;
                case Arm64Const.UC_ARM64_REG_LR:
                    kvm.reg_write64(30, value.longValue());
                    break;
                case Arm64Const.UC_ARM64_REG_TPIDRRO_EL0:
                    kvm.reg_set_tpidrro_el0(value.longValue());
                    break;
                case Arm64Const.UC_ARM64_REG_NZCV:
                    kvm.reg_set_nzcv(kvm.reg_read_nzcv() & ~NZCV_MASK | value.longValue() & NZCV_MASK);
                    break;
                default:
                    throw new KvmException("regId=" + regId);
            }
        } catch (KvmException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public byte[] reg_read_vector(int regId) throws BackendException {
        if (replaying()) {
            throw new IllegalStateException("A replayed step reads only x0-x30, w0-w30, sp, pc and nzcv, regId=" + regId + ": " + replayedPc());
        }
        checkVectorRegId(regId, true);
        try {
            return kvm.reg_read_vector(regId - Arm64Const.UC_ARM64_REG_Q0);
        } catch (KvmException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void reg_write_vector(int regId, byte[] vector) throws BackendException {
        checkNotReplaying("reg_write_vector regId=" + regId);
        checkVectorRegId(regId, true);
        try {
            kvm.reg_write_vector(regId - Arm64Const.UC_ARM64_REG_Q0, vector);
        } catch (KvmException e) {
            throw new BackendException(e);
        }
    }

    @Override
    protected byte[] addSoftBreakPoint(long address, int svcNumber, boolean thumb) {
        return Arm64Svc.assembleBrk(svcNumber);
    }
}
