package com.github.unidbg.arm.backend.kvm;

import com.github.unidbg.Emulator;
import com.github.unidbg.Family;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.Detachable;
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
    private static final long ESR_WNR = 1 << 6; // a data abort of a write

    /**
     * Index of x0-x30, sp_el0 and pc in a record of the step ring, see vectors.S.
     */
    private static final int RECORD_PC = 32;

    /**
     * A load-exclusive a watchpoint stopped has this many instructions after it run by a step, unless a store-exclusive
     * or a CLREX comes first: see {@link KvmBackend#stepExclusive(boolean)}.
     */
    private static final int EXCLUSIVE_MAX_STEPS = 16;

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
        watchpoints = new KvmWatchpoint[kvm.getWRPs()];
        zeroBlockSize = Kvm.getZeroBlockSize();
    }

    /**
     * The read / write hooks, by the watchpoint each takes, null for a free one.
     */
    private final KvmWatchpoint[] watchpoints;

    /**
     * The bytes DC ZVA zeroes, as DCZID_EL0 has it.
     */
    private final int zeroBlockSize;

    @Override
    public void hook_add_new(ReadHook callback, long begin, long end, Object user_data) throws BackendException {
        addWatchpoint(callback, begin, end, user_data, false);
    }

    @Override
    public void hook_add_new(WriteHook callback, long begin, long end, Object user_data) throws BackendException {
        addWatchpoint(callback, begin, end, user_data, true);
    }

    private void addWatchpoint(Detachable callback, long begin, long end, Object user, boolean write) {
        for (int i = 0; i < watchpoints.length; i++) {
            if (watchpoints[i] == null) {
                final int slot = i;
                final KvmWatchpoint watchpoint = new KvmWatchpoint(callback, begin, end, user, write);
                watchpoints[slot] = watchpoint;
                kvm.set_watchpoint(slot, watchpoint.registers.dbgwvr, watchpoint.registers.dbgwcr);
                updateWatching();
                callback.onAttach(() -> {
                    if (watchpoints[slot] == watchpoint) {
                        watchpoints[slot] = null;
                        kvm.set_watchpoint(slot, 0, 0);
                        updateWatching();
                    }
                });
                return;
            }
        }
        throw new UnsupportedOperationException("Max WRPs: " + watchpoints.length);
    }

    /**
     * Whether any write hook is on, see {@link #onDataAbort(long, long, long)}.
     */
    private boolean watchingWrites;

    /**
     * The watchpoints on with any read / write hook, and the guest records their accesses while every hook only looks.
     */
    private void updateWatching() {
        boolean watching = false;
        boolean replayable = true;
        watchingWrites = false;
        for (KvmWatchpoint watchpoint : watchpoints) {
            if (watchpoint != null) {
                watching = true;
                watchingWrites |= watchpoint.write;
                replayable &= watchpoint.replayable();
            }
        }
        kvm.set_watching(watching);
        setWatchRing(watching && replayable);
    }

    /**
     * Calls the hooks whose range the access begins in. False for an access that faults, as unicorn tells by the page
     * of its first byte, the instruction making no more: like unicorn, a write is reported before it faults, a read
     * only when it can be done.
     */
    private boolean reportAccess(boolean write, long address, int size, long value) {
        boolean faults = tables.denies(address, write);
        if (faults && !write) {
            return false;
        }
        for (KvmWatchpoint watchpoint : watchpoints) {
            if (watchpoint != null && watchpoint.write == write && watchpoint.covers(address)) {
                watchpoint.onAccess(this, address, size, value);
            }
        }
        return !faults;
    }

    /**
     * Calls the hooks for size bytes at the address, as unicorn does, 8 at most at a time, with the values of a write.
     * False at an access that faults, as {@link #reportAccess(boolean, long, int, long)}.
     */
    private boolean report(boolean write, long address, byte[] bytes, int size) {
        for (int off = 0; off < size; off += 8) {
            int chunk = Math.min(size - off, 8);
            long value = 0;
            for (int i = 0; i < chunk; i++) {
                value |= (bytes[off + i] & 0xffL) << (i * 8);
            }
            if (!reportAccess(write, address + off, chunk, value)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Whether a read hook, or a write hook, takes an access beginning at the address.
     */
    private boolean watched(boolean write, long address) {
        for (KvmWatchpoint watchpoint : watchpoints) {
            if (watchpoint != null && watchpoint.write == write && watchpoint.covers(address)) {
                return true;
            }
        }
        return false;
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
        long base = ldst.rn == 31 ? kvm.reg_read_sp64() : kvm.reg_read64(ldst.rn);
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
     * A watchpoint stopped the instruction at pc before its accesses, which the guest did not record: reports them as
     * unicorn does, each register on its own, and has the instruction step over the watchpoints. Like unicorn, an
     * exclusive pair is one access of both registers' bytes, and DC ZVA writes its block a byte at a time.
     */
    private void onWatchpoint(long pc) {
        A64LoadStore ldst = watched(pc);
        switch (ldst.kind) {
            case A64LoadStore.PLAIN:
                reportPlain(ldst);
                break;
            case A64LoadStore.LOAD_EXCLUSIVE:
                report(false, address(ldst), new byte[16], ldst.size * ldst.count);
                loadExclusive(ldst.insn);
                exclusiveSteps = EXCLUSIVE_MAX_STEPS;
                stepExclusive(true);
                break;
            case A64LoadStore.STORE_EXCLUSIVE:
                // Where reads are watched too, a load-exclusive from the address stopped and set the monitor; else one
                // ran unwatched, as did any CLREX, and set the monitor the watchpoint cleared, which is assumed
                if (storeExclusive(ldst.insn, pc, !watched(false, address(ldst)))) {
                    return;
                }
                break; // it runs, and faults
            case A64LoadStore.ZERO_BLOCK:
                reportZeroBlock(ldst);
                break;
            default:
                throw new UnsupportedOperationException("Read / write hooks of a load or store not decoded yet: " + ldst.describe(pc));
        }
        kvm.step_over();
    }

    /**
     * Reports the accesses of a plain load or store, each register on its own, up to one that faults.
     */
    private void reportPlain(A64LoadStore ldst) {
        long address = address(ldst);
        for (int i = 0; i < ldst.count; i++) {
            byte[] bytes = ldst.write ? registerBytes(ldst, ldst.regs[i]) : new byte[16];
            if (!report(ldst.write, address + (long) i * ldst.size, bytes, ldst.size)) {
                break;
            }
        }
    }

    private void reportZeroBlock(A64LoadStore ldst) {
        long target = xzr(ldst.regs[0]);
        if (tables.denies(target, true)) { // like unicorn, the store that faults is the one at the address given
            reportAccess(true, target, 1, 0);
            return;
        }
        long address = target & -zeroBlockSize; // in the page of the address
        for (int i = 0; i < zeroBlockSize; i++) {
            reportAccess(true, address + i, 1, 0);
        }
    }

    /**
     * A data abort of the instruction at pc before any watchpoint stopped it, as the hardware takes one for a write whose
     * first byte EL0 may not write, and for some that cross into such a page: like unicorn, which calls the write hooks
     * before it faults, reports its writes up to the one that faults. A store-exclusive that faults reports nothing, as
     * at a watchpoint.
     */
    private void onDataAbort(long pc, long esr, long far) {
        if (steppedOver() || !watchingWrites) {
            return;
        }
        A64LoadStore ldst = watched(pc);
        switch (ldst.kind) {
            case A64LoadStore.PLAIN:
                if (ldst.write) {
                    reportPlain(ldst);
                }
                break;
            case A64LoadStore.ZERO_BLOCK:
                reportZeroBlock(ldst);
                break;
            case A64LoadStore.LOAD_EXCLUSIVE:
            case A64LoadStore.STORE_EXCLUSIVE:
                break;
            default:
                if ((esr & ESR_WNR) != 0 && watched(true, far)) {
                    throw new UnsupportedOperationException("Read / write hooks of a load or store not decoded yet: " + ldst.describe(pc));
                }
                break;
        }
    }

    @Override
    protected void replayWatch(int after) {
        long pc = recorded(RECORD_PC);
        A64LoadStore ldst = watched(pc);
        if (ldst.kind != A64LoadStore.PLAIN) {
            throw new UnsupportedOperationException("Read / write hooks of a load or store not decoded yet: " + ldst.describe(pc));
        }
        // Index 31 of a record is SP_EL0, the base register 31
        long address = ldst.address(recorded(ldst.rn), ldst.rm >= 0 && ldst.rm != 31 ? recorded(ldst.rm) : 0);
        long mask = ldst.size < 8 ? (1L << (ldst.size * 8)) - 1 : -1L;
        for (int i = 0; i < ldst.count; i++) {
            final int reg = ldst.regs[i];
            final long access = address + (long) i * ldst.size;
            final int size = ldst.size;
            if (ldst.write) {
                if (!reportAccess(true, access, size, reg == 31 ? 0 : recorded(reg) & mask)) {
                    break;
                }
            } else if (tables.denies(access, false)) { // it faulted there, without the post record
                break;
            } else if (after >= 0 && reg != 31) { // what it read is in the register after it
                final long value = recordedIn(after, reg) & mask;
                for (final KvmWatchpoint watchpoint : watchpoints) {
                    if (watchpoint != null && !watchpoint.write && watchpoint.covers(access)) {
                        replayRead(() -> watchpoint.onAccess(this, access, size, value), access, size, value);
                    }
                }
            } else { // the hooks read the value: a load into the zero register keeps nothing, and one without the post record faulted at an access after this one
                reportAccess(false, access, size, 0);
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
        int insn = instruction(pc);
        if ((insn & 0x3f800000) == 0x08000000) { // load / store exclusive
            if ((insn & (1 << 22)) != 0) { // load
                loadExclusive(insn);
                kvm.set_spsr_ss(true);
                return;
            }
            endExclusiveSteps();
            if (!storeExclusive(insn, pc, false)) {
                kvm.set_spsr_ss(true);
            }
            return;
        }
        if ((insn & 0xfffff0ff) == 0xd503305f) { // CLREX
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
     * The size of the exclusive access of the instruction, and whether it pairs two registers.
     */
    private static int exclusiveUnit(int insn) {
        return 1 << (insn >>> 30);
    }

    private static boolean exclusivePair(int insn) {
        return (insn & (1 << 21)) != 0;
    }

    private long exclusiveAddressOf(int insn) {
        int rn = (insn >>> 5) & 0x1f;
        return rn == 31 ? kvm.reg_read_sp64() : kvm.reg_read64(rn);
    }

    /**
     * A load-exclusive runs: it sets the monitor to its address, its size and the bytes there, unless it faults.
     */
    private void loadExclusive(int insn) {
        long address = exclusiveAddressOf(insn);
        int size = exclusivePair(insn) ? exclusiveUnit(insn) * 2 : exclusiveUnit(insn);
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
    private boolean storeExclusive(int insn, long pc, boolean assumeMonitor) {
        long address = exclusiveAddressOf(insn);
        int unit = exclusiveUnit(insn);
        boolean pair = exclusivePair(insn);
        int size = pair ? unit * 2 : unit;
        if ((address & (size - 1)) != 0 || tables.denies(address, true)) {
            exclusiveAddress = -1;
            return false;
        }
        boolean success = assumeMonitor || address == exclusiveAddress && size == exclusiveSize && Arrays.equals(kvm.mem_read(address, size), exclusiveValue);
        exclusiveAddress = -1;
        if (success) {
            ByteBuffer data = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN);
            data.putLong(xzr(insn & 0x1f));
            if (pair) {
                data.position(unit);
                data.putLong(xzr((insn >>> 10) & 0x1f));
            }
            byte[] bytes = Arrays.copyOf(data.array(), size);
            report(false, address, new byte[16], size);
            report(true, address, bytes, size);
            kvm.mem_write(address, bytes);
        }
        int rs = (insn >>> 16) & 0x1f;
        if (rs != 31) {
            kvm.reg_write64(rs, success ? 0 : 1);
        }
        kvm.reg_set_pc64(pc + 4);
        kvm.set_spsr_ss(false); // the step exception of the next instruction comes first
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
            case EC_AA64_BKPT: {
                boolean lifted = liftBreakPoint(elr);
                int bkpt = (int) (esr & 0xffff);
                interruptHookNotifier.notifyCallSVC(this, ARMEmulator.EXCP_BKPT, bkpt);
                if (lifted) {
                    rearmAfterStep();
                }
                return true;
            }
            case EC_WATCHPOINT:
                onWatchpoint(elr);
                return true;
            case EC_UNKNOWN: // unicorn reports an undefined instruction as EXCP_UDEF, which the handler throws for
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
                case Arm64Const.UC_ARM64_REG_PC:
                    if (value.longValue() != kvm.reg_read_pc64()) {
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
