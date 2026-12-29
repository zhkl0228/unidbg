package com.github.unidbg.arm.backend.kvm;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.KvmBackend;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.WriteHook;
import unicorn.Arm64Const;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

public class KvmBackend64 extends KvmBackend {

    private static final int EC_AA64_BKPT = 0x3c;
    private static final int EC_WATCHPOINT = 0x34; // from a lower EL

    /**
     * An MRS or MSR that EL1 traps: the ID registers, undefined for EL0, which a CPU with FEAT_IDST reports here and any
     * other as EC_UNKNOWN.
     */
    private static final int EC_SYSTEM_REGISTER = 0x18;
    private static final int SYSTEM_REGISTER_MASK = 0x31fc01; // Op0, Op1, CRn, direction
    private static final int ID_REGISTER_READ = 0x300001; // Op0 3, Op1 0, CRn 0, a read
    private static final long ESR_WNR = 1 << 6; // a data abort of a write

    /**
     * Index of x0-x30, sp_el0 and pc in a record of the step ring, see vectors.S.
     */
    private static final int RECORD_PC = 32;

    /**
     * A load-exclusive a watchpoint stopped has this many instructions after it run by a step, unless a store-exclusive
     * or a CLREX comes first: see {@link KvmBackend#stepExclusive(boolean)}. They are the 128 bytes the two may be apart
     * for the architecture to have their loop end.
     */
    private static final int EXCLUSIVE_MAX_STEPS = 32;

    /**
     * The flags of the pstate of EL0 in SPSR_EL1, which also holds its mode and its masks.
     */
    private static final long NZCV_MASK = 0xf0000000L;

    public KvmBackend64(Emulator<?> emulator, Kvm kvm) throws BackendException {
        super(emulator, kvm);

        // The guest records the accesses while every hook only looks
        watchpoints = new KvmWatchpoints(kvm, tables, this, (watching, replayable) -> setWatchRing(watching && replayable));
        zeroBlockSize = Kvm.getZeroBlockSize();
    }

    /**
     * The read / write hooks, on the watchpoints.
     */
    private final KvmWatchpoints watchpoints;

    /**
     * The bytes DC ZVA zeroes, as DCZID_EL0 has it.
     */
    private final int zeroBlockSize;

    @Override
    public void hook_add_new(ReadHook callback, long begin, long end, Object user_data) throws BackendException {
        watchpoints.add(callback, begin, end, user_data, false);
    }

    @Override
    public void hook_add_new(WriteHook callback, long begin, long end, Object user_data) throws BackendException {
        watchpoints.add(callback, begin, end, user_data, true);
    }

    private int instruction(long pc) {
        return ByteBuffer.wrap(kvm.mem_read(pc, 4)).order(ByteOrder.LITTLE_ENDIAN).getInt(); // a breakpoint as it is
    }

    /**
     * The load or store at pc, without a soft breakpoint there: one may go back after it ran, before its replay.
     */
    private A64LoadStore watched(long pc) {
        return A64LoadStore.decode(ByteBuffer.wrap(mem_read(pc, 4)).order(ByteOrder.LITTLE_ENDIAN).getInt());
    }

    /**
     * The address of the access, from the registers as they are.
     */
    private long address(A64LoadStore ldst) {
        long base;
        switch (ldst.rn) {
            case 31:
                base = kvm.reg_read_sp64();
                break;
            case A64LoadStore.PC:
                base = kvm.reg_read_pc64();
                break;
            default:
                base = kvm.reg_read64(ldst.rn);
                break;
        }
        return ldst.address(base, ldst.rm >= 0 ? xzr(ldst.rm) : 0);
    }

    /**
     * The bytes of a register a store writes, little-endian: 16 of a SIMD & FP one, 8 of a general one.
     */
    private byte[] registerBytes(A64LoadStore ldst, int reg) {
        if (ldst.simd) {
            return kvm.reg_read_vector(reg);
        }
        return ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).putLong(xzr(reg)).array();
    }

    /**
     * The bytes of the general registers of an exclusive or a compare and swap: of the first, and with a pair of the
     * second after them.
     */
    private byte[] generalBytes(A64LoadStore ldst, int first, int second) {
        ByteBuffer bytes = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
        bytes.putLong(0, xzr(first));
        if (ldst.count == 2) {
            bytes.putLong(ldst.size, xzr(second));
        }
        return Arrays.copyOf(bytes.array(), ldst.size * ldst.count);
    }

    /**
     * A watchpoint stopped the instruction at pc before its accesses, which the guest did not record: reports them as
     * unicorn does, each register on its own, and has the instruction step over the watchpoints. Like unicorn, an
     * exclusive pair is one access of both registers' bytes, as is a CASP, and DC ZVA writes its block a byte at a time.
     */
    private void onWatchpoint(long pc) {
        A64LoadStore ldst = watched(pc);
        switch (ldst.kind) {
            case A64LoadStore.PLAIN:
                reportPlain(ldst);
                break;
            case A64LoadStore.LOAD_EXCLUSIVE:
                watchpoints.report(false, address(ldst), new byte[16], ldst.size * ldst.count);
                loadExclusive(ldst);
                exclusiveSteps = EXCLUSIVE_MAX_STEPS;
                stepExclusive(true);
                break;
            case A64LoadStore.STORE_EXCLUSIVE:
                // Where reads are watched too, a load-exclusive from the address stopped and set the monitor; else one
                // ran unwatched, as did any CLREX, and set the monitor the watchpoint cleared, which is assumed
                if (storeExclusive(ldst, pc, !watchpoints.watched(false, address(ldst)))) {
                    return;
                }
                break; // it runs, and faults
            case A64LoadStore.ZERO_BLOCK:
                reportZeroBlock(ldst);
                break;
            case A64LoadStore.ATOMIC:
            case A64LoadStore.COMPARE_SWAP:
                reportAtomic(ldst);
                break;
            default:
                throw new UnsupportedOperationException("Read / write hooks of a load or store not decoded yet: " + ldst.describe(pc));
        }
        kvm.step_over();
    }

    /**
     * Reports the accesses of a plain load or store, each register on its own, or each element of the registers, up to
     * one that faults.
     */
    private void reportPlain(A64LoadStore ldst) {
        long address = address(ldst);
        byte[][] registers = new byte[ldst.count][];
        for (int i = 0; i < ldst.count; i++) {
            registers[i] = ldst.write ? registerBytes(ldst, ldst.regs[i]) : new byte[16];
        }
        for (int element = ldst.lane; element < ldst.lane + ldst.elements; element++) {
            for (byte[] register : registers) {
                byte[] bytes = Arrays.copyOfRange(register, element * ldst.size, (element + 1) * ldst.size);
                if (!watchpoints.report(ldst.write, address, bytes, ldst.size)) {
                    return;
                }
                address += ldst.size;
            }
        }
    }

    /**
     * Reports an atomic memory operation or a compare and swap: a read, then a write of what it stores, which like
     * unicorn is what was there when the comparison fails.
     */
    private void reportAtomic(A64LoadStore ldst) {
        long address = address(ldst);
        int size = ldst.size * ldst.count;
        if (!watchpoints.report(false, address, new byte[16], size)) {
            return;
        }
        byte[] bytes = kvm.mem_read(address, size);
        if (ldst.kind == A64LoadStore.ATOMIC) {
            ByteBuffer value = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).put(bytes);
            bytes = value.putLong(0, ldst.combine(value.getLong(0), xzr(ldst.rs))).array();
        } else if (Arrays.equals(bytes, generalBytes(ldst, ldst.rs, ldst.rs + 1))) {
            bytes = generalBytes(ldst, ldst.regs[0], ldst.regs[1]);
        }
        watchpoints.report(true, address, bytes, size);
    }

    private void reportZeroBlock(A64LoadStore ldst) {
        long target = A64LoadStore.untagged(xzr(ldst.regs[0]));
        if (tables.denies(target, true)) { // like unicorn, the store that faults is the one at the address given
            watchpoints.reportAccess(true, target, 1, 0);
            return;
        }
        long address = target & -zeroBlockSize; // in the page of the address
        for (int i = 0; i < zeroBlockSize; i++) {
            watchpoints.reportAccess(true, address + i, 1, 0);
        }
    }

    /**
     * A data abort of the instruction at pc before any watchpoint stopped it, as the hardware takes one for a write whose
     * first byte EL0 may not write, and for some that cross into such a page: like unicorn, which calls the write hooks
     * before it faults, reports its writes up to the one that faults, and the read of an atomic memory operation from
     * memory EL0 may read but not write. A store-exclusive that faults reports nothing, as at a watchpoint, nor does an
     * alignment fault, which comes before the accesses.
     */
    private void onDataAbort(long pc, long esr, long far) {
        if (steppedOver() || !watchpoints.watching() || (esr & 0x3f) == FSC_ALIGNMENT) {
            return;
        }
        A64LoadStore ldst = watched(pc);
        switch (ldst.kind) {
            case A64LoadStore.PLAIN:
                if (ldst.write) {
                    reportPlain(ldst);
                }
                break;
            case A64LoadStore.ATOMIC:
            case A64LoadStore.COMPARE_SWAP:
                reportAtomic(ldst);
                break;
            case A64LoadStore.ZERO_BLOCK:
                reportZeroBlock(ldst);
                break;
            case A64LoadStore.LOAD_EXCLUSIVE:
            case A64LoadStore.STORE_EXCLUSIVE:
                break;
            default:
                if ((esr & ESR_WNR) != 0 && watchpoints.watched(true, far)) {
                    throw new UnsupportedOperationException("Read / write hooks of a load or store not decoded yet: " + ldst.describe(pc));
                }
                break;
        }
    }

    /**
     * Runs the instruction at pc in place of a CPU that does not have it, as that of a Raspberry Pi 4 lacks AES and SHA, and
     * what came with ARMv8.1 to 8.3. False for one that is undefined here too.
     */
    private boolean runOptional(long pc) {
        int insn = instruction(pc);
        A64LoadStore ldst = A64LoadStore.decode(insn);
        if (ldst.isOptional()) {
            runLoadStore(ldst, pc);
        } else if (ldst.isAuthenticated()) {
            loadAuthenticated(ldst, pc);
        } else if (!kvm.run_vector(insn)) {
            return false;
        }
        kvm.reg_set_pc64(pc + 4);
        return true;
    }

    private void setRegister(int index, long value) {
        if (index != 31) {
            kvm.reg_write64(index, value);
        }
    }

    /**
     * An access that EL0 may not make faults as that of a CPU that has the instruction does.
     */
    private void checkAccess(long pc, long address, boolean read, boolean write) {
        boolean deniesRead = read && tables.denies(address, false);
        if (deniesRead || write && tables.denies(address, true)) {
            long esr = (deniesRead ? 0 : ESR_WNR) | (tables.isMapped(address) ? FSC_PERMISSION : FSC_TRANSLATION);
            onDataAbort(pc, esr, address);
            throw handleAbort(EC_DATAABORT, esr, address);
        }
    }

    private void loadAuthenticated(A64LoadStore ldst, long pc) {
        long address = A64LoadStore.untagged(address(ldst));
        checkAccess(pc, address, true, false);
        checkAccess(pc, address + ldst.size - 1, true, false);
        if (watchpoints.watching()) {
            reportPlain(ldst);
        }
        long value = ByteBuffer.wrap(kvm.mem_read(address, ldst.size)).order(ByteOrder.LITTLE_ENDIAN).getLong();
        if ((ldst.insn & (1 << 11)) != 0) { // LDRAA Xt, [Xn, #simm]!
            if (ldst.rn == 31) {
                kvm.reg_set_sp64(address(ldst));
            } else {
                kvm.reg_write64(ldst.rn, address(ldst));
            }
        }
        setRegister(ldst.regs[0], value);
    }

    /**
     * One that is not within 16 aligned bytes faults.
     */
    private void runLoadStore(A64LoadStore ldst, long pc) {
        long address = A64LoadStore.untagged(address(ldst));
        int size = ldst.size * ldst.count;
        boolean atomic = ldst.kind != A64LoadStore.PLAIN;
        if ((address & 0xf) + size > 16) {
            throw handleAbort(EC_DATAABORT, (ldst.write ? ESR_WNR : 0) | FSC_ALIGNMENT, address);
        }
        checkAccess(pc, address, atomic || !ldst.write, atomic || ldst.write);
        if (watchpoints.watching()) {
            if (atomic) {
                reportAtomic(ldst);
            } else {
                reportPlain(ldst);
            }
        }
        kvm.run_load_store(ldst.insn, address);
    }

    @Override
    protected void replayWatch(int after) {
        long pc = recorded(RECORD_PC);
        A64LoadStore ldst = watched(pc);
        if (ldst.kind != A64LoadStore.PLAIN) {
            throw new UnsupportedOperationException("Read / write hooks of a load or store not decoded yet: " + ldst.describe(pc));
        }
        // Index 31 of a record is SP_EL0, the base register 31, and 32 the pc, the base of a literal
        long address = ldst.address(recorded(ldst.rn), ldst.rm >= 0 && ldst.rm != 31 ? recorded(ldst.rm) : 0);
        long mask = ldst.size < 8 ? (1L << (ldst.size * 8)) - 1 : -1L;
        for (int i = 0; i < ldst.count; i++) {
            final int reg = ldst.regs[i];
            final long access = address + (long) i * ldst.size;
            final int size = ldst.size;
            if (ldst.write) {
                if (!watchpoints.reportAccess(true, access, size, reg == 31 ? 0 : recorded(reg) & mask)) {
                    break;
                }
            } else if (watchpoints.faults(false, access, size)) { // it faulted there, without the post record
                break;
            } else if (after >= 0 && reg != 31) { // what it read is in the register after it
                final long value = recordedIn(after, reg) & mask;
                watchpoints.forEach(false, access, watchpoint -> replayRead(() -> watchpoint.onAccess(this, access, size, value), access, size, value));
            } else { // the hooks read the value: a load into the zero register keeps nothing, and one without the post record faulted at an access after this one
                watchpoints.reportAccess(false, access, size, 0);
            }
        }
    }

    @Override
    protected boolean stepsCode() {
        return true;
    }

    @Override
    protected int codeSize(long pc) {
        return 4;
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
     * A stepped store-exclusive would always fail, the monitor cleared by the step exception after its load-exclusive,
     * and an LDXR / STXR loop retry forever: like unicorn, the monitor is kept here instead. A load-exclusive runs and
     * sets it to its address, its size and the bytes there; CLREX runs and clears it; a store-exclusive is done here, when
     * it stores what the monitor holds, the address and size of the load-exclusive and the bytes still there, and
     * skipped. One that faults runs, and faults.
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
        A64LoadStore ldst = A64LoadStore.decode(instruction(pc));
        if (ldst.kind == A64LoadStore.LOAD_EXCLUSIVE) {
            loadExclusive(ldst);
        } else if (ldst.kind == A64LoadStore.STORE_EXCLUSIVE) {
            endExclusiveSteps();
            if (storeExclusive(ldst, pc, false)) {
                return;
            }
        } else if ((ldst.insn & 0xfffff0ff) == 0xd503305f) { // CLREX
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

    /**
     * A load-exclusive runs: it sets the monitor to its address, its size and the bytes there, unless it faults.
     */
    private void loadExclusive(A64LoadStore ldst) {
        long address = address(ldst);
        int size = ldst.size * ldst.count;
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
     * with assumeMonitor. Like unicorn, a success reports a read and then a write of all the bytes, 8 at a time. False
     * for one that faults, which runs.
     */
    private boolean storeExclusive(A64LoadStore ldst, long pc, boolean assumeMonitor) {
        long address = address(ldst);
        int size = ldst.size * ldst.count;
        if ((address & (size - 1)) != 0 || tables.denies(address, true)) {
            exclusiveAddress = -1;
            return false;
        }
        boolean success = assumeMonitor && !exclusiveLost || address == exclusiveAddress && size == exclusiveSize && Arrays.equals(kvm.mem_read(address, size), exclusiveValue);
        exclusiveAddress = -1;
        exclusiveLost = false;
        if (success) {
            byte[] bytes = generalBytes(ldst, ldst.regs[0], ldst.regs[1]);
            watchpoints.report(false, address, new byte[16], size);
            watchpoints.report(true, address, bytes, size);
            kvm.mem_write(address, bytes);
        }
        if (ldst.rs != 31) {
            kvm.reg_write64(ldst.rs, success ? 0 : 1);
        }
        kvm.reg_set_pc64(pc + 4);
        kvm.set_spsr_ss(false); // the step exception of the next instruction comes first
        takeAccessPc();
        return true;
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
            case EC_AA64_BKPT:
                onBreakPointTrap(elr, (int) (esr & 0xffff), false);
                return true;
            case EC_WATCHPOINT:
                onWatchpoint(elr);
                return true;
            case EC_SYSTEM_REGISTER:
                if ((esr & SYSTEM_REGISTER_MASK) != ID_REGISTER_READ) {
                    throw new UnsupportedOperationException("System register trap esr=0x" + Long.toHexString(esr) + ", pc=0x" + Long.toHexString(elr));
                }
            case EC_UNKNOWN: // unicorn reports an undefined instruction as EXCP_UDEF, which the handler emulates or throws for
                if (runOptional(elr)) {
                    return true;
                }
                interruptHookNotifier.notifyCallSVC(this, ARMEmulator.EXCP_UDEF, 0);
                return true;
            case EC_DATAABORT:
                onDataAbort(elr, esr, far);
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
                case Arm64Const.UC_ARM64_REG_FPSR:
                case Arm64Const.UC_ARM64_REG_FPCR:
                    return kvm.reg_read_fp_status(regId == Arm64Const.UC_ARM64_REG_FPCR);
                case Arm64Const.UC_ARM64_REG_TPIDR_EL0:
                    return kvm.reg_read_tpidr_el0();
                case Arm64Const.UC_ARM64_REG_TPIDRRO_EL0:
                    return kvm.reg_read_tpidrro_el0();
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
                case Arm64Const.UC_ARM64_REG_PC:
                    if (watchpoints.reporting()) {
                        accessPcWritten(value);
                    } else if (value.longValue() != kvm.reg_read_pc64()) {
                        kvm.reg_set_pc64(value.longValue());
                        pcWritten();
                    }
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
                case Arm64Const.UC_ARM64_REG_FPSR:
                case Arm64Const.UC_ARM64_REG_FPCR:
                    kvm.reg_set_fp_status(regId == Arm64Const.UC_ARM64_REG_FPCR, value.longValue() & 0xffffffffL);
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
    protected byte[] addSoftBreakPoint(long address, boolean thumb) {
        return Arm64Svc.assembleBrk(0);
    }
}
