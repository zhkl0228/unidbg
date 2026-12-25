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
    private static final int EC_WATCHPOINT = 0x34; // from a lower EL
    private static final long ESR_WNR = 1 << 6; // a data abort of a write

    private static final long CPSR_T = 1 << 5;
    private static final long CPSR_C = 1L << 29;
    /**
     * ITSTATE in the cpsr: IT[1:0] in bits 26:25, IT[7:2] in bits 15:10.
     */
    private static final long CPSR_IT = (3L << 25) | (0x3fL << 10);

    private static final int A32_CLREX = 0xf57ff01f;
    private static final int T32_CLREX = 0xf3bf8f2f;

    /**
     * A load-exclusive a watchpoint stopped has this many instructions after it run by a step, unless a store-exclusive
     * or a CLREX comes first, as on the 64-bit side: 128 bytes of Thumb.
     */
    private static final int EXCLUSIVE_MAX_STEPS = 64;

    private static final long MASK = 0xffffffffL;

    /**
     * The register indices of a record, see vectors.S: r0-r14 in x0-x14.
     */
    private static final int RECORD_PC = 32;
    private static final int RECORD_CPSR = 33;

    private final AlignmentFixup alignmentFixup;

    /**
     * The read / write hooks, on the watchpoints.
     */
    private final KvmWatchpoints watchpoints;

    /**
     * The registers before the instruction a watchpoint or an abort stopped.
     */
    private final A32LoadStore.Registers registers = new A32LoadStore.Registers() {
        @Override
        public long core(int n) {
            return kvm.reg_read64(n) & MASK;
        }
        @Override
        public byte[] d(int n) {
            return Arrays.copyOfRange(kvm.reg_read_vector(n >> 1), (n & 1) * 8, (n & 1) * 8 + 8);
        }
        @Override
        public boolean carry() {
            return (kvm.reg_read_nzcv() & CPSR_C) != 0;
        }
    };

    /**
     * The registers before the instruction of the watch record being replayed, which has general registers alone.
     */
    private final A32LoadStore.Registers recordedRegisters = new A32LoadStore.Registers() {
        @Override
        public long core(int n) {
            return recorded(n) & MASK;
        }
        @Override
        public byte[] d(int n) {
            throw new IllegalStateException("A watch record of D registers: " + replayedPc());
        }
        @Override
        public boolean carry() {
            return (recorded(RECORD_CPSR) & CPSR_C) != 0;
        }
    };

    public KvmBackend32(Emulator<?> emulator, Kvm kvm) throws BackendException {
        super(emulator, kvm);
        // The guest records the accesses while every hook only looks
        this.watchpoints = new KvmWatchpoints(kvm, tables, this, (watching, replayable) -> setWatchRing(watching && replayable));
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

    /**
     * The code at the address as it is, a breakpoint included.
     */
    private int code(long address, int size) {
        return littleEndian(kvm.mem_read(address, size));
    }

    private static int littleEndian(byte[] bytes) {
        ByteBuffer buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        return bytes.length == 2 ? buffer.getShort() & 0xffff : buffer.getInt();
    }

    /**
     * The load or store at pc, without a soft breakpoint there, of A32 or Thumb as the cpsr has it.
     */
    private A32LoadStore decode(long pc, long cpsr) {
        if ((cpsr & CPSR_T) == 0) {
            return A32LoadStore.decodeArm(littleEndian(mem_read(pc, 4)));
        }
        int hw1 = littleEndian(mem_read(pc, 2));
        return thumb32(hw1) ? A32LoadStore.decodeThumb32(hw1 << 16 | littleEndian(mem_read(pc + 2, 2))) : A32LoadStore.decodeThumb16(hw1);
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

    @Override
    protected void clearExclusive() {
        exclusiveAddress = -1;
    }

    /**
     * As on the 64-bit side, see KvmBackend64: a load-exclusive runs and sets the monitor, CLREX runs and clears it, a
     * store-exclusive is done here, when it stores what the monitor holds, and skipped. One its condition skips runs.
     */
    @Override
    protected void stepInstruction(long pc) {
        if (exclusiveSteps > 0 && --exclusiveSteps == 0) {
            stepExclusive(false);
        }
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
            long address = exclusiveAddress(exclusive);
            if (exclusive.load) {
                loadExclusive(address, exclusive.size);
            } else {
                endExclusiveSteps();
                if (storeExclusive(exclusive, address, pc, cpsr, false)) {
                    return;
                }
            }
        } else if (passes && (insn == A32_CLREX || insn == T32_CLREX)) {
            exclusiveAddress = -1;
            endExclusiveSteps();
        }
        kvm.set_spsr_ss(true);
    }

    /**
     * The steps left of those after a load-exclusive a watchpoint stopped, 0 for none.
     */
    private int exclusiveSteps;

    private void endExclusiveSteps() {
        if (exclusiveSteps > 0) {
            exclusiveSteps = 0;
            stepExclusive(false);
        }
    }

    private long exclusiveAddress(Exclusive exclusive) {
        return (kvm.reg_read64(exclusive.rn) + exclusive.offset) & MASK;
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
     * when it stores what the monitor holds, the address and size of the load-exclusive and the bytes still there, or
     * with assumeMonitor. Like unicorn, a success reports a read and then a write of all the bytes. False for one that
     * faults, which runs.
     */
    private boolean storeExclusive(Exclusive exclusive, long address, long pc, long cpsr, boolean assumeMonitor) {
        if ((address & (exclusive.size - 1)) != 0 || tables.denies(address, true)) {
            exclusiveAddress = -1;
            return false;
        }
        boolean success = assumeMonitor && !exclusiveLost || address == exclusiveAddress && exclusive.size == exclusiveSize && Arrays.equals(kvm.mem_read(address, exclusive.size), exclusiveValue);
        exclusiveAddress = -1;
        exclusiveLost = false;
        if (success) {
            ByteBuffer data = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN);
            data.putInt((int) kvm.reg_read64(exclusive.rt));
            if (exclusive.rt2 >= 0) {
                data.putInt((int) kvm.reg_read64(exclusive.rt2));
            }
            byte[] bytes = Arrays.copyOf(data.array(), exclusive.size);
            watchpoints.report(false, address, new byte[8], exclusive.size);
            watchpoints.report(true, address, bytes, exclusive.size);
            kvm.mem_write(address, bytes);
        }
        kvm.reg_write64(exclusive.rd, success ? 0 : 1);
        kvm.reg_set_pc64(pc + 4);
        kvm.reg_set_nzcv(advanceIt(cpsr));
        kvm.set_spsr_ss(false); // the step exception of the next instruction comes first
        takeAccessPc();
        return true;
    }

    @Override
    public void hook_add_new(ReadHook callback, long begin, long end, Object user_data) throws BackendException {
        watchpoints.add(callback, begin, end, user_data, false);
    }

    @Override
    public void hook_add_new(WriteHook callback, long begin, long end, Object user_data) throws BackendException {
        watchpoints.add(callback, begin, end, user_data, true);
    }

    private Exclusive exclusive(A32LoadStore ldst) {
        return ldst.thumb ? thumbExclusive(ldst.insn) : armExclusive(ldst.insn);
    }

    /**
     * A watchpoint stopped the instruction at pc before its accesses: reports them as unicorn does and has the
     * instruction step over the watchpoints, as on the 64-bit side.
     */
    private void onWatchpoint(long pc) {
        A32LoadStore ldst = decode(pc, kvm.reg_read_nzcv());
        switch (ldst.kind) {
            case A32LoadStore.PLAIN:
                reportPlain(ldst, pc);
                break;
            case A32LoadStore.LOAD_EXCLUSIVE: {
                Exclusive exclusive = exclusive(ldst);
                long address = exclusiveAddress(exclusive);
                watchpoints.report(false, address, new byte[8], exclusive.size);
                loadExclusive(address, exclusive.size);
                exclusiveSteps = EXCLUSIVE_MAX_STEPS;
                stepExclusive(true);
                break;
            }
            case A32LoadStore.STORE_EXCLUSIVE: {
                Exclusive exclusive = exclusive(ldst);
                long address = exclusiveAddress(exclusive);
                // As on the 64-bit side, a load-exclusive that ran unwatched set the monitor the watchpoint cleared
                if (storeExclusive(exclusive, address, pc, kvm.reg_read_nzcv(), !watchpoints.watched(false, address))) {
                    return;
                }
                break; // it runs, and faults
            }
            default:
                throw new UnsupportedOperationException("Read / write hooks of a load or store not decoded yet: " + ldst.describe(pc));
        }
        kvm.step_over();
    }

    /**
     * Reports the accesses of a load or store, up to one that faults.
     */
    private void reportPlain(A32LoadStore ldst, long pc) {
        long address = ldst.address(registers, pc);
        for (int i = 0; i < ldst.count; i++) {
            long value = ldst.write ? ldst.value(registers, pc, i) : 0;
            if (!watchpoints.reportAccess(ldst.write, (address + ldst.offsets[i]) & MASK, ldst.sizes[i], value)) {
                break;
            }
        }
    }

    /**
     * A data abort of the instruction at pc before any watchpoint stopped it: reports its writes up to the one that
     * faults, as on the 64-bit side.
     */
    private void onDataAbort(long pc, long esr, long far) {
        if (steppedOver() || watchpoints.noWriteHooks()) {
            return;
        }
        A32LoadStore ldst = decode(pc, kvm.reg_read_nzcv());
        switch (ldst.kind) {
            case A32LoadStore.PLAIN:
                if (ldst.write) {
                    reportPlain(ldst, pc);
                }
                break;
            case A32LoadStore.LOAD_EXCLUSIVE:
            case A32LoadStore.STORE_EXCLUSIVE:
                break;
            default:
                if ((esr & ESR_WNR) != 0 && watchpoints.watched(true, far)) {
                    throw new UnsupportedOperationException("Read / write hooks of a load or store not decoded yet: " + ldst.describe(pc));
                }
                break;
        }
    }

    @Override
    protected void replayWatch(int after) {
        long pc = recorded(RECORD_PC) & MASK;
        A32LoadStore ldst = decode(pc, recorded(RECORD_CPSR));
        if (ldst.kind != A32LoadStore.PLAIN) {
            throw new UnsupportedOperationException("Read / write hooks of a load or store not decoded yet: " + ldst.describe(pc));
        }
        long address = ldst.address(recordedRegisters, pc);
        for (int i = 0; i < ldst.count; i++) {
            final long access = (address + ldst.offsets[i]) & MASK;
            final int size = ldst.sizes[i];
            if (ldst.write) {
                if (!watchpoints.reportAccess(true, access, size, ldst.value(recordedRegisters, pc, i))) {
                    break;
                }
            } else if (watchpoints.faults(false, access, size)) { // it faulted there, without the post record
                break;
            } else if (after >= 0 && ldst.loaded(i) >= 0) { // what it read is in the register after it
                final long value = recordedAfter(after, ldst.loaded(i)) & (1L << (size * 8)) - 1;
                watchpoints.forEach(false, access, watchpoint -> replayRead(() -> watchpoint.onAccess(this, access, size, value), access, size, value));
            } else { // the hooks read the value: no register has it, or it faulted at an access after this one
                watchpoints.reportAccess(false, access, size, 0);
            }
        }
    }

    /**
     * What a load wrote to the register, of the post record: to the pc, whose bit 0 is the Thumb state after it.
     */
    private long recordedAfter(int after, int register) {
        if (register != 15) {
            return recordedIn(after, register);
        }
        return recordedIn(after, RECORD_PC) | ((recordedIn(after, RECORD_CPSR) & CPSR_T) != 0 ? 1 : 0);
    }

    @Override
    protected boolean handleSyndrome(int ec, long esr, long far, long elr) {
        switch (ec) {
            case EC_AA32_SVC: {
                int swi = (int) (esr & 0xffff);
                callSVC(elr, swi);
                return true;
            }
            case EC_AA32_BKPT: // a BKPT runs where its IT block skips it: the breakpoint does not hit, its instruction steps skipped
                onBreakPointTrap(elr, (int) (esr & 0xffff), itSkips(kvm.reg_read_nzcv()));
                return true;
            case EC_WATCHPOINT:
                onWatchpoint(elr);
                return true;
            case EC_UNKNOWN: // unicorn reports an undefined instruction as EXCP_UDEF, which the handler throws for
                interruptHookNotifier.notifyCallSVC(this, ARMEmulator.EXCP_UDEF, 0);
                return true;
            case EC_DATAABORT:
                if ((esr & 0x3f) == FSC_ALIGNMENT) {
                    // The backend runs it, where no watchpoint sees it: its accesses are reported here, unless a
                    // watchpoint stopped it first and they were
                    if (watchpoints.watching() && !steppedOver()) {
                        A32LoadStore ldst = decode(elr, kvm.reg_read_nzcv());
                        if (ldst.kind == A32LoadStore.PLAIN) {
                            reportPlain(ldst, elr);
                        }
                    }
                    if (alignmentFixup.run()) {
                        takeAccessPc();
                        return true;
                    }
                } else {
                    onDataAbort(elr, esr, far);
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
                case ArmConst.UC_ARM_REG_C13_C0_3:
                    return kvm.reg_read_tpidrro_el0() & 0xffffffffL;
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
                    if (watchpoints.reporting()) {
                        accessPcWritten(value);
                        break;
                    }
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
