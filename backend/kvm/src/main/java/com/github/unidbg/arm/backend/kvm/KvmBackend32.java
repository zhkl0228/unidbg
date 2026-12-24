package com.github.unidbg.arm.backend.kvm;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.EventMemHook;
import com.github.unidbg.arm.backend.KvmBackend;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.WriteHook;
import keystone.Keystone;
import keystone.KeystoneArchitecture;
import keystone.KeystoneEncoded;
import keystone.KeystoneMode;
import unicorn.ArmConst;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

public class KvmBackend32 extends KvmBackend {

    private static final int EC_AA32_SVC = 0x11;
    private static final int EC_AA32_BKPT = 0x38;

    private static final long CPSR_T = 1 << 5;
    /**
     * ITSTATE in the cpsr: IT[1:0] in bits 26:25, IT[7:2] in bits 15:10.
     */
    private static final long CPSR_IT = (3L << 25) | (0x3fL << 10);

    private static final int A32_CLREX = 0xf57ff01f;
    private static final int T32_CLREX = 0xf3bf8f2f;

    /**
     * The register indices of a record, see vectors.S: r0-r14 in x0-x14.
     */
    private static final int RECORD_PC = 32;
    private static final int RECORD_CPSR = 33;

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
    protected boolean stepsCode() {
        return true;
    }

    /**
     * ITSTATE of the cpsr.
     */
    private static int itState(long cpsr) {
        return (int) (((cpsr >>> 25) & 3) | ((cpsr >>> 8) & 0xfc));
    }

    /**
     * Whether the IT block of the instruction the cpsr is before skips it: its condition fails.
     */
    static boolean itSkips(long cpsr) {
        int it = itState(cpsr);
        return (it & 0xf) != 0 && !conditionPasses(it >>> 4, cpsr);
    }

    /**
     * The cpsr after an instruction, its ITSTATE advanced, as ITAdvance() has it.
     */
    static long advanceIt(long cpsr) {
        int it = itState(cpsr);
        it = (it & 7) == 0 ? 0 : (it & 0xe0) | ((it << 1) & 0x1f);
        return cpsr & ~CPSR_IT | ((it & 3L) << 25) | ((it & 0xfcL) << 8);
    }

    /**
     * ConditionHolds(): both 0b1110 and 0b1111 always hold.
     */
    static boolean conditionPasses(int cond, long cpsr) {
        boolean n = (cpsr & (1L << 31)) != 0;
        boolean z = (cpsr & (1L << 30)) != 0;
        boolean c = (cpsr & (1L << 29)) != 0;
        boolean v = (cpsr & (1L << 28)) != 0;
        boolean holds;
        switch (cond >>> 1) {
            case 0:
                holds = z;
                break;
            case 1:
                holds = c;
                break;
            case 2:
                holds = n;
                break;
            case 3:
                holds = v;
                break;
            case 4:
                holds = c && !z;
                break;
            case 5:
                holds = n == v;
                break;
            case 6:
                holds = n == v && !z;
                break;
            default:
                return true;
        }
        return ((cond & 1) == 0) == holds;
    }

    private static boolean thumb32(int hw1) {
        return (hw1 >>> 11) >= 0x1d;
    }

    /**
     * A32 is 4 bytes, Thumb 2 or 4 by its first halfword, which a breakpoint does not hide from here.
     */
    @Override
    protected int codeSize(long pc) {
        long cpsr = stepPstate();
        if ((cpsr & CPSR_T) == 0) {
            return 4;
        }
        if (itSkips(cpsr)) {
            return 0;
        }
        byte[] hw1 = mem_read(pc, 2);
        return thumb32((hw1[0] & 0xff) | (hw1[1] & 0xff) << 8) ? 4 : 2;
    }

    private int code(long address, int size) {
        ByteBuffer buffer = ByteBuffer.wrap(kvm.mem_read(address, size)).order(ByteOrder.LITTLE_ENDIAN);
        return size == 2 ? buffer.getShort() & 0xffff : buffer.getInt();
    }

    /**
     * An exclusive load or store, A32 or T32: its size, registers, -1 for none, and the offset of its address.
     */
    private static final class Exclusive {
        final boolean load;
        final int size;
        final int rn;
        final int offset;
        final int rt;
        final int rt2;
        final int rd;
        Exclusive(boolean load, int size, int rn, int offset, int rt, int rt2, int rd) {
            this.load = load;
            this.size = size;
            this.rn = rn;
            this.offset = offset;
            this.rt = rt;
            this.rt2 = rt2;
            this.rd = rd;
        }
    }

    /**
     * LDREX, STREX, LDAEX, STLEX and their B, H and D, null for another instruction.
     */
    private static Exclusive armExclusive(int insn) {
        if ((insn & 0x0f8002f0) != 0x01800290) {
            return null;
        }
        boolean load = (insn & (1 << 20)) != 0;
        int size = new int[]{4, 8, 1, 2}[(insn >>> 21) & 3];
        int rt = load ? (insn >>> 12) & 0xf : insn & 0xf;
        return new Exclusive(load, size, (insn >>> 16) & 0xf, 0, rt, size == 8 ? rt + 1 : -1, load ? -1 : (insn >>> 12) & 0xf);
    }

    private static Exclusive thumbExclusive(int insn) {
        int hw1 = insn >>> 16;
        boolean load = (hw1 & 0x10) != 0;
        if ((hw1 & 0xffe0) == 0xe840) { // LDREX, STREX
            return new Exclusive(load, 4, hw1 & 0xf, (insn & 0xff) << 2, (insn >>> 12) & 0xf, -1, load ? -1 : (insn >>> 8) & 0xf);
        }
        if ((hw1 & 0xffe0) == 0xe8c0 && (insn & 0x40) != 0) { // the other sizes, LDAEX and STLEX
            int size = 1 << ((insn >>> 4) & 3);
            return new Exclusive(load, size, hw1 & 0xf, 0, (insn >>> 12) & 0xf, size == 8 ? (insn >>> 8) & 0xf : -1, load ? -1 : insn & 0xf);
        }
        return null;
    }

    /**
     * The exclusive monitor, which the step exceptions clear, as the last load-exclusive set it: its address, -1 for
     * none, size and the bytes it read.
     */
    private long exclusiveAddress = -1;
    private int exclusiveSize;
    private byte[] exclusiveValue;

    /**
     * As on the 64-bit side, see KvmBackend64: a load-exclusive runs and sets the monitor, CLREX runs and clears it, a
     * store-exclusive is done here, when it stores what the monitor holds, and skipped. One its condition skips runs.
     */
    @Override
    protected void stepInstruction(long pc) {
        if (!tables.isMapped(pc)) { // the fetch faults
            kvm.set_spsr_ss(true);
            return;
        }
        long cpsr = kvm.reg_read_nzcv();
        int insn;
        boolean passes;
        Exclusive exclusive;
        if ((cpsr & CPSR_T) != 0) {
            int hw1 = code(pc, 2);
            if (!thumb32(hw1) || ((pc + 2) & 0xfff) == 0 && !tables.isMapped(pc + 2)) {
                kvm.set_spsr_ss(true);
                return;
            }
            insn = hw1 << 16 | code(pc + 2, 2);
            passes = !itSkips(cpsr);
            exclusive = thumbExclusive(insn);
        } else {
            insn = code(pc, 4);
            passes = conditionPasses(insn >>> 28, cpsr);
            exclusive = armExclusive(insn);
        }
        if (passes && exclusive != null) {
            long address = (kvm.reg_read64(exclusive.rn) + exclusive.offset) & 0xffffffffL;
            if (exclusive.load) {
                loadExclusive(address, exclusive.size);
            } else if (storeExclusive(exclusive, address, pc, cpsr)) {
                return;
            }
        } else if (passes && (insn == A32_CLREX || insn == T32_CLREX)) {
            exclusiveAddress = -1;
        }
        kvm.set_spsr_ss(true);
    }

    /**
     * A load-exclusive runs: it sets the monitor to its address, its size and the bytes there, unless it faults.
     */
    private void loadExclusive(long address, int size) {
        exclusiveAddress = -1;
        if ((address & (size - 1)) == 0 && !tables.denies(address, false)) {
            exclusiveAddress = address;
            exclusiveSize = size;
            exclusiveValue = kvm.mem_read(address, size);
        }
    }

    /**
     * Does the store-exclusive at pc here and skips it, the step exception of the next instruction first: it succeeds
     * when it stores what the monitor holds, the address and size of the load-exclusive and the bytes still there. False
     * for one that faults, which runs.
     */
    private boolean storeExclusive(Exclusive exclusive, long address, long pc, long cpsr) {
        if ((address & (exclusive.size - 1)) != 0 || tables.denies(address, true)) {
            exclusiveAddress = -1;
            return false;
        }
        boolean success = address == exclusiveAddress && exclusive.size == exclusiveSize && Arrays.equals(kvm.mem_read(address, exclusive.size), exclusiveValue);
        exclusiveAddress = -1;
        if (success) {
            ByteBuffer data = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN);
            data.putInt((int) kvm.reg_read64(exclusive.rt));
            if (exclusive.rt2 >= 0) {
                data.putInt((int) kvm.reg_read64(exclusive.rt2));
            }
            kvm.mem_write(address, Arrays.copyOf(data.array(), exclusive.size));
        }
        kvm.reg_write64(exclusive.rd, success ? 0 : 1);
        kvm.reg_set_pc64(pc + 4);
        kvm.reg_set_nzcv(advanceIt(cpsr));
        kvm.set_spsr_ss(false); // the step exception of the next instruction comes first
        return true;
    }

    @Override
    public void hook_add_new(ReadHook callback, long begin, long end, Object user_data) throws BackendException {
        throw new UnsupportedOperationException();
    }

    @Override
    public void hook_add_new(WriteHook callback, long begin, long end, Object user_data) throws BackendException {
        throw new UnsupportedOperationException();
    }

    /**
     * No watchpoint is set, see {@link #hook_add_new(ReadHook, long, long, Object)}.
     */
    @Override
    protected void replayWatch(int after) {
        throw new IllegalStateException("A watch record of 32-bit code: pc=0x" + Long.toHexString(recorded(15)));
    }

    @Override
    protected boolean handleSyndrome(int ec, long esr, long far, long elr) {
        switch (ec) {
            case EC_AA32_SVC: {
                int swi = (int) (esr & 0xffff);
                callSVC(elr, swi);
                return true;
            }
            case EC_AA32_BKPT: {
                boolean lifted = liftBreakPoint(elr);
                // A BKPT runs where its IT block skips it: the breakpoint does not hit, its instruction steps skipped
                if (!lifted || !itSkips(kvm.reg_read_nzcv())) {
                    int bkpt = (int) (esr & 0xffff);
                    interruptHookNotifier.notifyCallSVC(this, ARMEmulator.EXCP_BKPT, bkpt);
                }
                if (lifted) {
                    rearmAfterStep();
                }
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
        if (replaying()) {
            return replayedRegister(regId);
        }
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
                    return kvm.reg_read64(regId - ArmConst.UC_ARM_REG_R0) & 0xffffffffL;
                case ArmConst.UC_ARM_REG_SP:
                    return kvm.reg_read64(13) & 0xffffffffL;
                case ArmConst.UC_ARM_REG_LR:
                    return kvm.reg_read64(14) & 0xffffffffL;
                case ArmConst.UC_ARM_REG_PC:
                    return kvm.reg_read_pc64() & 0xffffffffL;
                case ArmConst.UC_ARM_REG_CPSR:
                    return kvm.reg_read_nzcv() & 0xffffffffL;
                case ArmConst.UC_ARM_REG_C1_C0_2:
                    return kvm.reg_read_cpacr_el1();
                default:
                    throw new KvmException("regId=" + regId);
            }
        } catch (KvmException e) {
            throw new BackendException(e);
        }
    }

    /**
     * A register of the step being replayed, from its record. Like unicorn2, a 32-bit register reads as an unsigned long.
     */
    private Number replayedRegister(int regId) {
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
                return recorded(regId - ArmConst.UC_ARM_REG_R0) & 0xffffffffL;
            case ArmConst.UC_ARM_REG_SP:
                return recorded(13) & 0xffffffffL;
            case ArmConst.UC_ARM_REG_LR:
                return recorded(14) & 0xffffffffL;
            case ArmConst.UC_ARM_REG_PC:
                return recorded(RECORD_PC) & 0xffffffffL;
            case ArmConst.UC_ARM_REG_CPSR:
                return recorded(RECORD_CPSR) & 0xffffffffL;
            default:
                throw new IllegalStateException("A replayed step reads only r0-r12, sp, lr, pc and cpsr, regId=" + regId + ": " + replayedPc());
        }
    }

    @Override
    public void reg_write(int regId, Number value) throws BackendException {
        checkNotReplaying("reg_write regId=" + regId);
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
                case ArmConst.UC_ARM_REG_PC: { // bit 0 the Thumb state, as unicorn2 has it, and out of any IT block
                    long pc = value.longValue() & 0xfffffffeL;
                    long thumb = (value.longValue() & 1) != 0 ? CPSR_T : 0;
                    long cpsr = kvm.reg_read_nzcv();
                    if (pc != kvm.reg_read_pc64() || (cpsr & CPSR_T) != thumb) {
                        kvm.reg_set_pc64(pc);
                        kvm.reg_set_nzcv(cpsr & ~(CPSR_IT | CPSR_T) | thumb);
                        pcWritten();
                    }
                    break;
                }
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
        if (replaying()) {
            throw new IllegalStateException("A replayed step reads only r0-r12, sp, lr, pc and cpsr, regId=" + regId + ": " + replayedPc());
        }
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
        checkNotReplaying("reg_write_vector regId=" + regId);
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
    protected byte[] addSoftBreakPoint(long address, boolean thumb) {
        try (Keystone keystone = new Keystone(KeystoneArchitecture.Arm, thumb ? KeystoneMode.ArmThumb : KeystoneMode.Arm)) {
            KeystoneEncoded encoded = keystone.assemble("bkpt #0");
            return encoded.getMachineCode();
        }
    }

}
