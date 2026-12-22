package com.github.unidbg.arm.backend.hypervisor;

import capstone.api.Disassembler;
import capstone.api.DisassemblerFactory;
import capstone.api.Instruction;
import capstone.api.arm64.OpInfo;
import capstone.api.arm64.OpValue;
import capstone.api.arm64.Operand;
import com.alibaba.fastjson.util.IOUtils;
import com.github.unidbg.Emulator;
import com.github.unidbg.Family;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.backend.*;
import com.github.unidbg.arm.backend.HypervisorFactory;
import com.github.unidbg.debugger.BreakPoint;
import com.github.unidbg.debugger.BreakPointCallback;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;
import keystone.Keystone;
import keystone.KeystoneArchitecture;
import keystone.KeystoneEncoded;
import keystone.KeystoneMode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.*;

public class HypervisorBackend64 extends HypervisorBackend {

    private static final Logger log = LoggerFactory.getLogger(HypervisorBackend64.class);

    public HypervisorBackend64(Emulator<?> emulator, Hypervisor hypervisor) throws BackendException {
        super(emulator, hypervisor);

        breakpoints = new HypervisorBreakPoint[hypervisor.getBRPs()];
        watchpoints = new HypervisorWatchpoint[hypervisor.getWRPs()];
    }

    private Disassembler disassembler;
    private Keystone keystone;

    private synchronized Disassembler createDisassembler() {
        if (disassembler == null) {
            this.disassembler = DisassemblerFactory.createArm64Disassembler();
            this.disassembler.setDetail(true);
        }
        return disassembler;
    }

    private synchronized Keystone getKeystone() {
        if (keystone == null) {
            this.keystone = new Keystone(KeystoneArchitecture.Arm64, KeystoneMode.LittleEndian);
        }
        return keystone;
    }

    private static final long DARWIN_KERNEL_BASE = 0xffffff80001f0000L;
    private static final long _COMM_PAGE64_BASE_ADDRESS = DARWIN_KERNEL_BASE + 0xc000 /* In TTBR0 */;

    @Override
    public void mem_map(long address, long size, int perms) throws BackendException {
        if (address == DARWIN_KERNEL_BASE) {
            throw new BackendException();
        }

        super.mem_map(address, size, perms);
        onMemoryChanged(address, size);
    }

    @Override
    public void mem_protect(long address, long size, int perms) throws BackendException {
        super.mem_protect(address, size, perms);
        onMemoryChanged(address, size);
    }

    @Override
    public void mem_unmap(long address, long size) throws BackendException {
        super.mem_unmap(address, size);
        onMemoryChanged(address, size);
    }

    private void onMemoryChanged(long address, long size) {
        if (steppingHandler instanceof CodeHookEscaper) {
            ((CodeHookEscaper) steppingHandler).onMemoryChanged(address, size);
            updateStepWindow();
        }
    }

    private DebugHook debugCallback;
    private Object debugUserData;
    private long debugBegin;
    private long debugEnd;

    @Override
    public void debugger_add(DebugHook callback, long begin, long end, Object userData) throws BackendException {
        this.debugCallback = callback;
        this.debugUserData = userData;
        this.debugBegin = begin;
        this.debugEnd = end;
    }

    private final HypervisorBreakPoint[] breakpoints;
    private final Deque<ExceptionVisitor> visitorStack = new ArrayDeque<>();

    private int singleStep;

    @Override
    public void setSingleStep(int singleStep) {
        this.singleStep = singleStep;
        step();
    }

    @Override
    public BreakPoint addBreakPoint(long address, BreakPointCallback callback, boolean thumb) {
        if (thumb) {
            throw new IllegalStateException();
        }
        int freeSlot = -1;
        for (int i = 0; i < breakpoints.length; i++) {
            if (breakpoints[i] != null && breakpoints[i].getAddress() == address) {
                return breakpoints[i];
            }
            if (freeSlot == -1 && breakpoints[i] == null) {
                freeSlot = i;
            }
        }
        if (freeSlot != -1) {
            HypervisorBreakPoint bp = new HypervisorBreakPoint(freeSlot, address, callback);
            bp.install(hypervisor);
            breakpoints[freeSlot] = bp;
            return bp;
        }
        throw new UnsupportedOperationException("Max BKPs: " + breakpoints.length);
    }

    @Override
    public boolean removeBreakPoint(long address) {
        for (int i = 0; i < breakpoints.length; i++) {
            if (breakpoints[i] != null && breakpoints[i].getAddress() == address) {
                breakpoints[i] = null;
                hypervisor.disable_hw_breakpoint(i);
                return true;
            }
        }
        return false;
    }

    @Override
    public void handleUnknownException(int ec, long esr, long far, long virtualAddress) {
        switch (ec) {
            case EC_DATAABORT:
                boolean isv = (esr & ARM_EL_ISV) != 0;
                boolean isWrite = ((esr >> 6) & 1) != 0;
                int sas = (int) ((esr >> 22) & 3);
                int accessSize = isv ? 1 << sas : 0;
                if (log.isDebugEnabled()) {
                    log.debug("handleDataAbort isWrite={}, accessSize={}, virtualAddress=0x{}", isWrite, accessSize, Long.toHexString(virtualAddress));
                }
                if (eventMemHookNotifier != null) {
                    eventMemHookNotifier.notifyDataAbort(isWrite, accessSize, virtualAddress);
                }
                break;
            case EC_INSNABORT:
                if (eventMemHookNotifier != null) {
                    eventMemHookNotifier.notifyInsnAbort(virtualAddress);
                }
                break;
            default:
                log.warn("handleUnknownException ec=0x{}, virtualAddress=0x{}, esr=0x{}, far=0x{}", Integer.toHexString(ec), Long.toHexString(virtualAddress), Long.toHexString(esr), Long.toHexString(far));
                break;
        }
    }

    private long lastHitPointAddress = -1;

    @Override
    public boolean handleException(long esr, long far, long elr, long cpsr) {
        try {
            return dispatchException(esr, far, elr, cpsr);
        } finally {
            updateStepWindow();
        }
    }

    @Override
    public boolean onCodeStep(long address) {
        CodeHookEscaper escaper = (CodeHookEscaper) steppingHandler;
        escaper.callback.hook(this, address, 4, escaper.user);
        return true;
    }

    /**
     * The step ring's memory, installed with the first code hook for its page map, and whether the guest records
     * into it: while the code hook is a {@link ReplayableCodeHook}.
     */
    private ByteBuffer stepRing;
    private boolean stepRingOn;
    /**
     * The step ring's control block fields the Java side writes, and the page map's offset: see stepring.S.
     */
    private static final int STEP_RING_MAP_BASE = 0x48;
    private static final int STEP_RING_MAP_ON = 0x50;
    private static final int STEP_RING_MAP = 0x100;

    /**
     * The offset in {@link #stepRing} of the record being replayed, -1 when none is: the registers come from it.
     */
    private int replayRecord = -1;

    /**
     * The read being replayed, whose bytes {@link #mem_read(long, long)} gives as they were read: its address, size
     * and value; readSize is 0 when none is.
     */
    private long readAddress;
    private int readSize;
    private long readValue;

    @Override
    public boolean onStepRing(int first, int count) {
        CodeHookEscaper escaper = (CodeHookEscaper) steppingHandler;
        try {
            int record = getPageSize() + first * Hypervisor.STEP_RECORD_SIZE;
            for (int i = 0; i < count && steppingHandler == escaper; i++, record += Hypervisor.STEP_RECORD_SIZE) {
                replayRecord = record;
                escaper.callback.hook(this, stepRing.getLong(record + Hypervisor.STEP_RECORD_PC), 4, escaper.user);
            }
        } finally {
            replayRecord = -1;
        }
        return true;
    }

    @Override
    public boolean onRingAccess(int record, int slot, long address, int size, long value, boolean known) {
        HypervisorWatchpoint watchpoint = watchpoints[slot];
        try {
            replayRecord = getPageSize() + record * Hypervisor.STEP_RECORD_SIZE;
            if (!watchpoint.isWrite() && known) {
                readAddress = address;
                readSize = size;
                readValue = value;
            }
            watchpoint.onAccess(this, address, size, value);
        } finally {
            replayRecord = -1;
            readSize = 0;
        }
        return true;
    }

    @Override
    public byte[] mem_read(long address, long size) throws BackendException {
        if (readSize > 0 && address == readAddress && size == readSize) {
            byte[] bytes = new byte[readSize];
            for (int i = 0; i < readSize; i++) {
                bytes[i] = (byte) (readValue >>> (i * 8));
            }
            return bytes;
        }
        return super.mem_read(address, size);
    }

    @Override
    public long mem_read_value(long address, int size) throws BackendException {
        if (readSize > 0 && address == readAddress && size == readSize) {
            return readValue;
        }
        return super.mem_read_value(address, size);
    }

    /**
     * A register as the step being replayed saw it.
     */
    private long recordedRegister(int regId) {
        int index;
        if (regId >= Arm64Const.UC_ARM64_REG_X0 && regId <= Arm64Const.UC_ARM64_REG_X28) {
            index = regId - Arm64Const.UC_ARM64_REG_X0;
        } else if (regId >= Arm64Const.UC_ARM64_REG_W0 && regId <= Arm64Const.UC_ARM64_REG_W30) {
            return stepRing.getLong(replayRecord + (regId - Arm64Const.UC_ARM64_REG_W0) * 8) & 0xffffffffL;
        } else {
            switch (regId) {
                case Arm64Const.UC_ARM64_REG_X29:
                    index = 29;
                    break;
                case Arm64Const.UC_ARM64_REG_LR:
                    index = 30;
                    break;
                case Arm64Const.UC_ARM64_REG_SP:
                    index = 31;
                    break;
                case Arm64Const.UC_ARM64_REG_PC:
                    index = 32;
                    break;
                case Arm64Const.UC_ARM64_REG_NZCV:
                    return stepRing.getLong(replayRecord + Hypervisor.STEP_RECORD_SPSR) & NZCV_MASK;
                default:
                    throw new IllegalStateException(notRecorded("regId=" + regId));
            }
        }
        return stepRing.getLong(replayRecord + index * 8);
    }

    private String notRecorded(String what) {
        return "A replayed step has x0-x30, sp, pc and nzcv only, not " + what + ": pc=0x" +
                Long.toHexString(stepRing.getLong(replayRecord + Hypervisor.STEP_RECORD_PC));
    }

    private void checkNotReplaying(String what) {
        if (replayRecord >= 0) {
            throw new IllegalStateException("A replayed step cannot change the state, " + what + ": pc=0x" +
                    Long.toHexString(stepRing.getLong(replayRecord + Hypervisor.STEP_RECORD_PC)));
        }
    }

    private long stepWindowBegin;
    private long stepWindowEnd;
    private long stepWindowSkip;

    /**
     * Hands the native code, and the guest's step ring, the step exceptions of the code hook they can take on their
     * own while no exception visitor waits: anywhere for a hook on every address; in the hooked range on the pages
     * the page map has open; else on the page stepped last in the range. A step anywhere else comes back through
     * handleException, which opens its page or moves the window.
     */
    private void updateStepWindow() {
        long begin = 0;
        long end = 0;
        if (steppingHandler instanceof CodeHookEscaper && visitorStack.isEmpty()) {
            CodeHookEscaper escaper = (CodeHookEscaper) steppingHandler;
            if (escaper.begin > escaper.end) {
                end = -1L; // unsigned, so every address but the last
            } else if (escaper.mapped) {
                begin = escaper.begin;
                end = escaper.end + 1;
            } else if (escaper.lastPage >= 0) {
                begin = escaper.lastPage;
                end = escaper.lastPage + escaper.pageSize;
                if (escaper.begin <= escaper.end) {
                    begin = Math.max(begin, escaper.begin);
                    end = Math.min(end, escaper.end + 1);
                }
            }
        }
        long skip = until - INS_SIZE;
        if (begin != stepWindowBegin || end != stepWindowEnd || skip != stepWindowSkip) {
            hypervisor.set_step_window(begin, end, skip);
            stepWindowBegin = begin;
            stepWindowEnd = end;
            stepWindowSkip = skip;
        }
        boolean ring = steppingHandler instanceof CodeHookEscaper &&
                ((CodeHookEscaper) steppingHandler).callback instanceof ReplayableCodeHook;
        if (ring != stepRingOn) {
            hypervisor.set_step_ring(ring);
            stepRingOn = ring;
        }
    }

    @Override
    protected void onUntilChanged() {
        updateStepWindow();
    }

    private boolean dispatchException(long esr, long far, final long elr, long cpsr) {
        int ec = (int) ((esr >> 26) & 0x3f);
        if (log.isDebugEnabled()) {
            Number x0 = reg_read(Arm64Const.UC_ARM64_REG_X0);
            log.debug("handleException syndrome=0x{}, far=0x{}, elr=0x{}, ec=0x{}, cpsr=0x{}, x0=0x{}", Long.toHexString(esr), Long.toHexString(far), Long.toHexString(elr), Integer.toHexString(ec), Long.toHexString(cpsr), Long.toHexString(x0.longValue()));
        }
        if (lastHitPointAddress != elr &&
                (ec == EC_SOFTWARESTEP || ec == EC_BREAKPOINT)) {
            while (!visitorStack.isEmpty()) {
                if (visitorStack.pop().onException(hypervisor, ec, elr)) {
                    return true;
                }
            }
            lastHitPointAddress = -1;
        }
        switch (ec) {
            case EC_AA64_SVC: {
                int swi = (int) (esr & 0xffff);
                callSVC(elr, swi);
                return true;
            }
            case EC_AA64_BKPT: {
                int bkpt = (int) (esr & 0xffff);
                notifyInterruptHook(ARMEmulator.EXCP_BKPT, bkpt);
                return true;
            }
            case EC_SOFTWARESTEP:
                onSoftwareStep(esr, elr, cpsr);
                return true;
            case EC_BREAKPOINT:
                lastHitPointAddress = elr;
                handleBreakpoint(esr, elr);
                return true;
            case EC_INSNABORT:
                return steppingHandler instanceof CodeHookEscaper &&
                        ((CodeHookEscaper) steppingHandler).onInsnAbort(elr);
            case EC_DATAABORT:
                return handleDataAbort(ec, esr, far, elr);
            case EC_SYSTEMREGISTERTRAP:
                return handleSystemRegisterTrap(esr, elr);
            default:
                log.warn("handleException ec=0x{}", Integer.toHexString(ec));
                throw new UnsupportedOperationException("handleException ec=0x" + Integer.toHexString(ec));
        }
    }

    private void handleBreakpoint(long esr, long elr) {
        notifyDebugEvent(esr, elr);
        for (int i = 0; i < breakpoints.length; i++) {
            HypervisorBreakPoint bp = breakpoints[i];
            if (bp != null && bp.getAddress() == elr) {
                hypervisor.disable_hw_breakpoint(i);
                visitorStack.push(ExceptionVisitor.breakRestorerVisitor(bp));
                step();
                break;
            }
        }
    }

    private boolean handleDataAbort(int ec, long esr, long far, long elr) {
        boolean isv = (esr & ARM_EL_ISV) != 0;
        boolean isWrite = ((esr >> 6) & 1) != 0;
        int sas = (int) ((esr >> 22) & 3);
        int dfsc = (int) (esr & 0x3f);
        int accessSize = isv ? 1 << sas : 0;
        if (log.isDebugEnabled()) {
            boolean s1ptw = ((esr >> 7) & 1) != 0;
            int len = 1 << sas;
            int srt = (int) ((esr >> 16) & 0x1f);
            log.debug("handle EC_DATAABORT ec=0x{}, isv={}, isWrite={}, s1ptw={}, len={}, srt={}, dfsc=0x{}, vaddr=0x{}, elr=0x{}", Integer.toHexString(ec), isv, isWrite, s1ptw, len, srt, Integer.toHexString(dfsc), Long.toHexString(far), Long.toHexString(elr));
        }
        if (dfsc == 0x00 && emulator.getFamily() == Family.iOS) {
            return handleCommRead(far, elr, accessSize);
        }
        if (eventMemHookNotifier != null) {
            eventMemHookNotifier.notifyDataAbort(isWrite, accessSize, far);
        }
        return false;
    }

    private boolean handleSystemRegisterTrap(long esr, long elr) {
        /*
         *  Direction: Indicates the direction of the trapped instruction.
         *  0b0	Write access, including MSR instructions.
         *  0b1	Read access, including MRS instructions.
         */
        boolean isRead = (esr & 1) != 0;
        int CRm = (int) ((esr >>> 1) & 0xf);
        int Rt = (int) ((esr >>> 5) & 0x1f);
        int CRn = (int) ((esr >>> 10) & 0xf);
        int Op1 = ((int) (esr >>> 14) & 0x7);
        int Op2 = ((int) (esr >>> 17) & 0x7);
        int Op0 = ((int) (esr >>> 20) & 0x3);
        if (isRead) {
            if (CRm == 0 && CRn == 14 && Op1 == 3 && Op0 == 3
                    && (Op2 == 1 /* CNTPCT_EL0 */ || Op2 == 2 /* CNTVCT_EL0 */)) {
                if (Rt < 31) {
                    hypervisor.reg_write64(Rt, 0);
                }
                hypervisor.reg_set_elr_el1(elr + 4);
                return true;
            }
        }
        throw new UnsupportedOperationException("EC_SYSTEMREGISTERTRAP isRead=" + isRead + ", CRm=" + CRm + ", CRn=" + CRn + ", Op1=" + Op1 + ", Op2=" + Op2 + ", Op0=" + Op0);
    }

    private void step() {
        if (singleStep < 0) {
            singleStep = 0;
        }
        hypervisor.enable_single_step(true);
    }

    private final HypervisorWatchpoint[] watchpoints;

    private void installWatchpoint(Detachable callback, long begin, long end, Object userData, boolean isWrite) {
        for (int i = 0; i < watchpoints.length; i++) {
            if (watchpoints[i] == null) {
                final int slot = i;
                final HypervisorWatchpoint wp = new HypervisorWatchpoint(callback, begin, end, userData, slot, isWrite);
                wp.install(hypervisor);
                watchpoints[slot] = wp;
                updateWatchRing();
                callback.onAttach(new UnHook() {
                    @Override
                    public void unhook() {
                        if (watchpoints[slot] == wp) {
                            watchpoints[slot] = null;
                            hypervisor.uninstall_watchpoint(slot);
                            updateWatchRing();
                        }
                    }
                });
                return;
            }
        }
        throw new UnsupportedOperationException("Max WRPs: " + watchpoints.length);
    }

    /**
     * The guest takes the watchpoints itself while every read / write hook only looks: a
     * {@link ReplayableReadHook} or {@link ReplayableWriteHook}.
     */
    private void updateWatchRing() {
        boolean replayable = false;
        for (HypervisorWatchpoint watchpoint : watchpoints) {
            if (watchpoint == null) {
                continue;
            }
            if (!watchpoint.isReplayable()) {
                replayable = false;
                break;
            }
            replayable = true;
        }
        if (replayable) {
            installStepRing();
        }
        if (stepRing != null) {
            hypervisor.set_watch_ring(replayable);
        }
    }

    private void installStepRing() {
        if (stepRing == null) {
            hypervisor.set_step_ring(false);
            stepRing = hypervisor.step_ring_buffer().order(ByteOrder.LITTLE_ENDIAN);
        }
    }

    @Override
    public boolean onMemoryAccess(int slot, long address, int size, long value) {
        watchpoints[slot].onAccess(this, address, size, value);
        return true;
    }

    private final Set<Integer> unknownAccesses = new HashSet<>();

    @Override
    public boolean onUnknownAccess(long pc, int insn) {
        if (unknownAccesses.add(insn)) {
            log.warn("Read / write hooks miss the accesses of an instruction not decoded yet: pc=0x{}, insn=0x{}", Long.toHexString(pc), String.format("%08x", insn));
        }
        return true;
    }

    @Override
    public void hook_add_new(ReadHook callback, long begin, long end, Object userData) throws BackendException {
        installWatchpoint(callback, begin, end, userData, false);
    }

    @Override
    public void hook_add_new(WriteHook callback, long begin, long end, Object userData) throws BackendException {
        installWatchpoint(callback, begin, end, userData, true);
    }

    private boolean isInDebugRange(long address) {
        return debugBegin >= debugEnd || (address >= debugBegin && address < debugEnd);
    }

    private void notifyDebugEvent(long esr, long address) {
        if (debugCallback != null && isInDebugRange(address)) {
            debugCallback.onBreak(this, address, INS_SIZE, debugUserData);
        } else {
            int status = (int) (esr & 0x3f);
            notifyInterruptHook(ARMEmulator.EXCP_BKPT, status);
        }
    }

    /**
     * Takes the step exceptions while it is set.
     */
    private abstract static class SteppingHandler {
        abstract void onSoftwareStep(long spsr, long address);
    }

    /**
     * Steps through the hooked range and fast-forwards outside it.
     * <p>
     * Every step exception clears the exclusive monitor, so a stepped store-exclusive always fails and an
     * LDXR / STXR loop retries forever. Like unicorn, this keeps its own monitor instead: a load-exclusive runs
     * and records the address and the bytes it reads; a store-exclusive is done here, and succeeds when it
     * stores to that address and memory still holds those bytes.
     */
    private class CodeHookEscaper extends SteppingHandler implements UnHook {
        private final CodeHook callback;
        private final long begin;
        private final long end;
        private final Object user;
        private int reentrySlot = -1;
        private long exclusiveAddress = -1;
        private byte[] exclusiveValue;
        private final int pageSize = getPageSize();
        private final long pageMask = pageSize - 1L;
        /**
         * The range's pages that lie in it whole, [interiorBegin, interiorEnd): only these can lose execute
         * permission without stopping code outside the range.
         */
        private final long interiorBegin;
        private final long interiorEnd;
        /**
         * The executable interior pages, to their permissions. While the hook is on they have no execute
         * permission except the open ones, so code entering the range from outside, returning or called back,
         * stops with an instruction abort; a page opens when stepping reaches it, and the open pages close again
         * when the code leaves the range. hv_vm_protect costs grow with the pages, so this protects the few pages
         * run between two exits instead of the whole range.
         */
        private final TreeMap<Long, Integer> pagePerms = new TreeMap<>();
        private final TreeSet<Long> openPages = new TreeSet<>();
        /**
         * The page of the last instruction stepped in the range, open.
         */
        private long lastPage = -1;
        /**
         * Whether the step ring's page map covers the range: a byte per page from the one at mapBase, set when
         * code there can run, which is unless the page is closed. The native code and the guest then take steps
         * anywhere in the range but on closed pages.
         */
        private final boolean mapped;
        private final long mapBase;
        CodeHookEscaper(CodeHook callback, long begin, long end, Object user) {
            this.callback = callback;
            this.begin = begin;
            this.end = end;
            this.user = user;
            if (begin > end) {
                this.interiorBegin = 0;
                this.interiorEnd = 0;
                this.mapped = false;
                this.mapBase = 0;
            } else {
                this.interiorBegin = (begin + pageMask) & ~pageMask;
                this.interiorEnd = (end + 1) & ~pageMask;
                this.mapBase = begin & ~pageMask;
                this.mapped = ((end & ~pageMask) - mapBase) / pageSize < pageSize - STEP_RING_MAP;
            }
        }
        private void setMapped(long page, boolean open) {
            if (mapped) {
                stepRing.put(STEP_RING_MAP + (int) ((page - mapBase) / pageSize), (byte) (open ? 1 : 0));
            }
        }
        void closeRange() {
            for (long page = interiorBegin; page < interiorEnd; page += pageSize) {
                int perms = hypervisor.get_page_perms(page);
                if (perms >= 0 && (perms & UnicornConst.UC_PROT_EXEC) != 0) {
                    pagePerms.put(page, perms);
                }
            }
            protect(pagePerms.keySet(), false);
            if (mapped) {
                for (long page = mapBase; page <= end; page += pageSize) {
                    setMapped(page, !pagePerms.containsKey(page));
                }
                stepRing.putLong(STEP_RING_MAP_BASE, mapBase / pageSize);
                stepRing.putLong(STEP_RING_MAP_ON, 1);
            }
        }
        /**
         * Gives the pages, sorted, their permissions with or without execute: one hv_vm_protect per run of
         * adjacent pages alike.
         */
        private void protect(Collection<Long> pages, boolean executable) {
            long runBegin = -1;
            long runEnd = -1;
            int runPerms = 0;
            for (long page : pages) {
                int perms = pagePerms.get(page);
                if (page != runEnd || perms != runPerms) {
                    if (runBegin >= 0) {
                        hypervisor.mem_protect(runBegin, runEnd - runBegin, executable ? runPerms : runPerms & ~UnicornConst.UC_PROT_EXEC);
                    }
                    runBegin = page;
                    runPerms = perms;
                }
                runEnd = page + pageSize;
            }
            if (runBegin >= 0) {
                hypervisor.mem_protect(runBegin, runEnd - runBegin, executable ? runPerms : runPerms & ~UnicornConst.UC_PROT_EXEC);
            }
        }
        private void openPage(long page) {
            Integer perms = pagePerms.get(page);
            if (perms != null && openPages.add(page)) {
                hypervisor.mem_protect(page, pageSize, perms);
                setMapped(page, true);
            }
        }
        private void closeOpenPages() {
            if (!openPages.isEmpty()) {
                protect(openPages, false);
                for (long page : openPages) {
                    setMapped(page, false);
                }
                openPages.clear();
            }
            lastPage = -1;
        }
        /**
         * The range's pages were mapped, unmapped or protected: take their permissions anew.
         */
        void onMemoryChanged(long address, long size) {
            long from = Math.max(interiorBegin, address & ~pageMask);
            long to = Math.min(interiorEnd, address + size);
            for (long page = from; page < to; page += pageSize) {
                pagePerms.remove(page);
                openPages.remove(page);
                int perms = hypervisor.get_page_perms(page);
                boolean closed = perms >= 0 && (perms & UnicornConst.UC_PROT_EXEC) != 0;
                if (closed) {
                    pagePerms.put(page, perms);
                    hypervisor.mem_protect(page, pageSize, perms & ~UnicornConst.UC_PROT_EXEC);
                }
                setMapped(page, !closed);
            }
            lastPage = -1;
        }
        /**
         * Like unicorn, end is inclusive and begin > end covers every address.
         */
        private boolean isInRange(long address) {
            return begin > end || (address >= begin && address <= end);
        }
        @Override
        void onSoftwareStep(long spsr, long address) {
            UnidbgPointer pointer = UnidbgPointer.pointer(emulator, address);
            if (pointer == null) {
                hypervisor.reg_set_spsr_el1(spsr | Hypervisor.PSTATE$SS);
                return;
            }
            if (!notifyCallback(address)) {
                return;
            }
            // The hook may have written NZCV, which lives in SPSR_EL1 while stopped here
            spsr = hypervisor.reg_read_nzcv();
            int insn = pointer.getInt(0);
            // Load / store exclusive: size 0010000 L o1 Rs o0 Rt2 Rn Rt; o1 set with size 0x is CASP
            if ((insn & 0x3f800000) == 0x08000000 && ((insn & 0x00200000) == 0 || insn < 0)) {
                boolean pair = (insn & 0x00200000) != 0;
                int size = pair ? 8 << ((insn >>> 30) & 1) : 1 << (insn >>> 30);
                int rn = (insn >>> 5) & 0x1f;
                long target = rn == 31 ? hypervisor.reg_read_sp64() : hypervisor.reg_read64(rn);
                if ((insn & 0x00400000) != 0) {
                    exclusiveAddress = target;
                    exclusiveValue = mem_read(target, size);
                } else {
                    storeExclusive(insn, address, target, size, pair);
                    hypervisor.reg_set_elr_el1(address + 4);
                    // SS clear: the step exception comes before the next instruction runs, which reports it
                    hypervisor.reg_set_spsr_el1(spsr & ~Hypervisor.PSTATE$SS);
                    return;
                }
            } else if ((insn & 0xfffff0ff) == 0xd503305f) { // CLREX
                exclusiveAddress = -1;
            }
            hypervisor.reg_set_spsr_el1(spsr | Hypervisor.PSTATE$SS);
        }
        private void storeExclusive(int insn, long pc, long address, int size, boolean pair) {
            boolean success = address == exclusiveAddress && Arrays.equals(mem_read(address, size), exclusiveValue);
            exclusiveAddress = -1;
            if (success) {
                int regSize = pair ? size / 2 : size;
                ByteBuffer buffer = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
                putRegister(buffer, insn & 0x1f, regSize);
                if (pair) {
                    putRegister(buffer, (insn >>> 10) & 0x1f, regSize);
                }
                reportStoreExclusive(insn, pc, address, size, pair, buffer.array());
                mem_write(address, buffer.array());
            }
            int rs = (insn >>> 16) & 0x1f;
            if (rs != 31) {
                hypervisor.reg_write64(rs, success ? 0 : 1);
            }
        }
        /**
         * Like unicorn, and the native code for the watched ones that run unstepped, a read and then a write.
         */
        private void reportStoreExclusive(int insn, long pc, long address, int size, boolean pair, byte[] bytes) {
            if (pair) {
                for (HypervisorWatchpoint watchpoint : watchpoints) {
                    if (watchpoint != null && watchpoint.covers(address)) {
                        onUnknownAccess(pc, insn);
                        return;
                    }
                }
                return;
            }
            long value = 0;
            for (int i = size - 1; i >= 0; i--) {
                value = (value << 8) | (bytes[i] & 0xff);
            }
            for (HypervisorWatchpoint watchpoint : watchpoints) {
                if (watchpoint != null && !watchpoint.isWrite() && watchpoint.covers(address)) {
                    watchpoint.onAccess(HypervisorBackend64.this, address, size, 0);
                }
            }
            for (HypervisorWatchpoint watchpoint : watchpoints) {
                if (watchpoint != null && watchpoint.isWrite() && watchpoint.covers(address)) {
                    watchpoint.onAccess(HypervisorBackend64.this, address, size, value);
                }
            }
        }
        /**
         * Register 31 is the zero register here.
         */
        private void putRegister(ByteBuffer buffer, int reg, int size) {
            long value = reg == 31 ? 0 : hypervisor.reg_read64(reg);
            switch (size) {
                case 1:
                    buffer.put((byte) value);
                    break;
                case 2:
                    buffer.putShort((short) value);
                    break;
                case 4:
                    buffer.putInt((int) value);
                    break;
                default:
                    buffer.putLong(value);
                    break;
            }
        }
        /**
         * @return true to keep stepping, false when a fast-forward has been set up
         */
        private boolean notifyCallback(long address) {
            if (isInRange(address)) {
                long page = address & ~pageMask;
                if (page != lastPage) {
                    openPage(page);
                    lastPage = page;
                }
                report(address);
                return true;
            }
            return !tryFastForward();
        }
        /**
         * Unicorn stops when the pc reaches the until address, before running or hooking it; here the svc there
         * runs to stop the emulation, so it is left out.
         */
        private void report(long address) {
            if (address != until - INS_SIZE) {
                callback.hook(HypervisorBackend64.this, address, 4, user);
            }
        }
        private boolean tryFastForward() {
            if (begin > end) {
                return false;
            }
            // Code entering a closed page, returning or called back, comes back through an instruction abort
            closeOpenPages();
            long lr = reg_read(Arm64Const.UC_ARM64_REG_LR).longValue();
            if (isInRange(lr) && !pagePerms.containsKey(lr & ~pageMask)) {
                // The return goes to a page partly outside the range, which keeps execute permission
                return tryFastForwardToAddress(lr);
            }
            if (pagePerms.isEmpty()) {
                return tryFastForwardToAddress(begin);
            }
            hypervisor.enable_single_step(false);
            return true;
        }

        /**
         * Removes the breakpoint a fast-forward set, if there is one and it has not fired.
         */
        private void endFastForward() {
            if (reentrySlot >= 0) {
                breakpoints[reentrySlot] = null;
                hypervisor.disable_hw_breakpoint(reentrySlot);
                reentrySlot = -1;
            }
        }
        private boolean tryFastForwardToAddress(long target) {
            for (int i = 0; i < breakpoints.length; i++) {
                if (breakpoints[i] == null) {
                    final int n = i;
                    reentrySlot = n;
                    visitorStack.push(new ExceptionVisitor() {
                        @Override
                        public boolean onException(Hypervisor hypervisor, int ec, long address) {
                            if (reentrySlot != n) {
                                return false; // the fast-forward already ended through an instruction abort
                            }
                            endFastForward();
                            if (ec == EC_BREAKPOINT) {
                                // Not run yet: the breakpoint returns through the guest's exception vector with
                                // SPSR.SS set, so stepping on runs it before the first step exception
                                report(address);
                            }
                            step();
                            return ec == EC_BREAKPOINT;
                        }
                    });
                    HypervisorBreakPoint bp = new HypervisorBreakPoint(n, target, null);
                    bp.install(hypervisor);
                    breakpoints[n] = bp;
                    hypervisor.enable_single_step(false);
                    return true;
                }
            }
            return false;
        }
        /**
         * An instruction fetch from a closed page: code coming into the range from outside, either returning or
         * called back. The stage-2 fault resumes the guest directly with PSTATE.SS clear, so the step exception
         * comes before the instruction runs and reports it.
         */
        boolean onInsnAbort(long address) {
            long page = address & ~pageMask;
            if (!pagePerms.containsKey(page) || openPages.contains(page)) {
                return false;
            }
            endFastForward();
            openPage(page);
            step();
            return true;
        }
        @Override
        public void unhook() {
            endFastForward();
            protect(pagePerms.keySet(), true);
            pagePerms.clear();
            openPages.clear();
            stepRing.putLong(STEP_RING_MAP_ON, 0);
            steppingHandler = null;
            hypervisor.enable_single_step(false);
            updateStepWindow();
        }
    }

    private SteppingHandler steppingHandler;

    /**
     * Like unicorn, UC_ARM64_REG_NZCV is the N, Z, C and V flags only; the rest of the EL0 PSTATE (DAIF, SS,
     * BTYPE) stays as it is.
     */
    private static final long NZCV_MASK = 0xf0000000L;

    @Override
    public void hook_add_new(CodeHook callback, long begin, long end, Object userData) throws BackendException {
        if (steppingHandler != null) {
            throw new IllegalStateException("The hypervisor backend single-steps for one code hook at a time, now for "
                    + steppingHandler.getClass().getSimpleName() + ": begin=0x" + Long.toHexString(begin) + ", end=0x" + Long.toHexString(end));
        }
        CodeHookEscaper escaper = new CodeHookEscaper(callback, begin, end, userData);
        installStepRing();
        this.steppingHandler = escaper;
        escaper.closeRange();
        step();
        updateStepWindow();
        callback.onAttach(escaper);
    }

    private void onSoftwareStep(long esr, long address, long spsr) {
        if (steppingHandler != null) {
            steppingHandler.onSoftwareStep(spsr, address);
            return;
        }

        if (singleStep <= 0) {
            hypervisor.enable_single_step(false);
            return;
        }
        if (--singleStep == 0) {
            hypervisor.enable_single_step(false);
            notifyDebugEvent(esr, address);
        } else {
            hypervisor.reg_set_spsr_el1(spsr | Hypervisor.PSTATE$SS);
        }
    }

    private boolean handleCommRead(long vaddr, long elr, int accessSize) {
        Pointer pc = Objects.requireNonNull(UnidbgPointer.pointer(emulator, elr));
        byte[] code = pc.getByteArray(0, 4);
        Instruction insn = createDisassembler().disasm(code, elr, 1)[0];
        if (log.isDebugEnabled()) {
            log.debug("handleCommRead vaddr=0x{}, elr=0x{}, asm={}", Long.toHexString(vaddr), Long.toHexString(elr), insn);
        }
        OpInfo opInfo = (OpInfo) insn.getOperands();
        if (opInfo.isUpdateFlags() || opInfo.isWriteBack() || !insn.getMnemonic().startsWith("ldr") || vaddr < _COMM_PAGE64_BASE_ADDRESS) {
            if (eventMemHookNotifier != null) {
                eventMemHookNotifier.notifyDataAbort(false, accessSize, vaddr);
            }
            return false;
        }
        Operand[] op = opInfo.getOperands();
        int offset = (int) (vaddr - _COMM_PAGE64_BASE_ADDRESS);
        switch (offset) {
            case 0x38: // uint64_t max memory size
            case 0x40:
            case 0x48:
            case 0x4c:
            case 0x50:
            case 0x58:
            case 0x60:
            case 0x64:
            case 0x90:
                return emulateCommPageLdr(insn, op, elr, 0);
            case 0x22: // uint8_t number of configured CPUs
            case 0x34: // uint8_t number of active CPUs (hw.activecpu)
            case 0x35: // uint8_t number of physical CPUs (hw.physicalcpu_max)
            case 0x36: // uint8_t number of logical CPUs (hw.logicalcpu_max)
                return emulateCommPageLdr(insn, op, elr, 1);
            default:
                throw new UnsupportedOperationException("vaddr=0x" + Long.toHexString(vaddr) + ", offset=0x" + Long.toHexString(offset));
        }
    }

    private boolean emulateCommPageLdr(Instruction insn, Operand[] op, long elr, Number val) {
        OpValue value = op[0].getValue();
        reg_write(insn.mapToUnicornReg(value.getReg()), val);
        hypervisor.reg_set_elr_el1(elr + 4);
        return true;
    }

    @Override
    public void enableVFP() {
        enableVFP(true);
    }

    @Override
    public void switchUserMode() {
    }

    @Override
    public void reg_write(int regId, Number value) throws BackendException {
        checkNotReplaying("regId=" + regId);
        try {
            if (regId >= Arm64Const.UC_ARM64_REG_X0 && regId <= Arm64Const.UC_ARM64_REG_X28) {
                hypervisor.reg_write64(regId - Arm64Const.UC_ARM64_REG_X0, value.longValue());
            } else if (regId >= Arm64Const.UC_ARM64_REG_W0 && regId <= Arm64Const.UC_ARM64_REG_W30) {
                hypervisor.reg_write64(regId - Arm64Const.UC_ARM64_REG_W0, value.longValue() & 0xFFFFFFFFL);
            } else {
                switch (regId) {
                    case Arm64Const.UC_ARM64_REG_SP:
                        hypervisor.reg_set_sp64(value.longValue());
                        break;
                    case Arm64Const.UC_ARM64_REG_X29:
                        hypervisor.reg_write64(29, value.longValue());
                        break;
                    case Arm64Const.UC_ARM64_REG_LR:
                        hypervisor.reg_write64(30, value.longValue());
                        break;
                    case Arm64Const.UC_ARM64_REG_TPIDR_EL0:
                        hypervisor.reg_set_tpidr_el0(value.longValue());
                        break;
                    case Arm64Const.UC_ARM64_REG_TPIDRRO_EL0:
                        hypervisor.reg_set_tpidrro_el0(value.longValue());
                        break;
                    case Arm64Const.UC_ARM64_REG_NZCV:
                        hypervisor.reg_set_nzcv(hypervisor.reg_read_nzcv() & ~NZCV_MASK | value.longValue() & NZCV_MASK);
                        break;
                    case Arm64Const.UC_ARM64_REG_CPACR_EL1:
                        hypervisor.reg_set_cpacr_el1(value.longValue());
                        break;
                    default:
                        throw new HypervisorException("regId=" + regId);
                }
            }
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public Number reg_read(int regId) throws BackendException {
        if (replayRecord >= 0) {
            return recordedRegister(regId);
        }
        try {
            if (regId >= Arm64Const.UC_ARM64_REG_X0 && regId <= Arm64Const.UC_ARM64_REG_X28) {
                return hypervisor.reg_read64(regId - Arm64Const.UC_ARM64_REG_X0);
            } else if (regId >= Arm64Const.UC_ARM64_REG_W0 && regId <= Arm64Const.UC_ARM64_REG_W30) {
                return hypervisor.reg_read64(regId - Arm64Const.UC_ARM64_REG_W0) & 0xffffffffL;
            } else {
                switch (regId) {
                    case Arm64Const.UC_ARM64_REG_SP:
                        return hypervisor.reg_read_sp64();
                    case Arm64Const.UC_ARM64_REG_X29:
                        return hypervisor.reg_read64(29);
                    case Arm64Const.UC_ARM64_REG_LR:
                        return hypervisor.reg_read64(30);
                    case Arm64Const.UC_ARM64_REG_PC:
                        return hypervisor.reg_read_pc64();
                    case Arm64Const.UC_ARM64_REG_NZCV:
                        return hypervisor.reg_read_nzcv() & NZCV_MASK;
                    case Arm64Const.UC_ARM64_REG_CPACR_EL1:
                        return hypervisor.reg_read_cpacr_el1();
                    default:
                        throw new HypervisorException("regId=" + regId);
                }
            }
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    /**
     * X0 to X30, as {@link #reg_read_batch(int[], long[])} last read them.
     */
    private final long[] xRegs = new long[31];

    /**
     * Reads X0 to X30 with one native call when regIds has any of them, the others like {@link #reg_read(int)}.
     */
    @Override
    public void reg_read_batch(int[] regIds, long[] values) throws BackendException {
        if (replayRecord >= 0) {
            for (int i = 0; i < regIds.length; i++) {
                values[i] = recordedRegister(regIds[i]);
            }
            return;
        }
        boolean xRead = false;
        for (int i = 0; i < regIds.length; i++) {
            int regId = regIds[i];
            int index;
            if (regId >= Arm64Const.UC_ARM64_REG_X0 && regId <= Arm64Const.UC_ARM64_REG_X28) {
                index = regId - Arm64Const.UC_ARM64_REG_X0;
            } else if (regId == Arm64Const.UC_ARM64_REG_X29) {
                index = 29;
            } else if (regId == Arm64Const.UC_ARM64_REG_LR) {
                index = 30;
            } else {
                values[i] = reg_read(regId).longValue();
                continue;
            }
            if (!xRead) {
                try {
                    hypervisor.reg_read_x(xRegs);
                } catch (HypervisorException e) {
                    throw new BackendException(e);
                }
                xRead = true;
            }
            values[i] = xRegs[index];
        }
    }

    @Override
    public void mem_write(long address, byte[] bytes) throws BackendException {
        checkNotReplaying("mem_write address=0x" + Long.toHexString(address));
        super.mem_write(address, bytes);
    }

    @Override
    public void emu_stop() throws BackendException {
        checkNotReplaying("emu_stop");
        super.emu_stop();
    }

    @Override
    public byte[] reg_read_vector(int regId) throws BackendException {
        if (replayRecord >= 0) {
            throw new IllegalStateException(notRecorded("regId=" + regId));
        }
        return super.reg_read_vector(regId);
    }

    @Override
    public void reg_write_vector(int regId, byte[] vector) throws BackendException {
        checkNotReplaying("regId=" + regId);
        super.reg_write_vector(regId, vector);
    }

    @Override
    protected byte[] addSoftBreakPoint(long address, int svcNumber, boolean thumb) {
        KeystoneEncoded encoded = getKeystone().assemble("brk #" + svcNumber);
        return encoded.getMachineCode();
    }

    @Override
    public synchronized void destroy() throws BackendException {
        super.destroy();

        IOUtils.close(disassembler);
        disassembler = null;

        if (keystone != null) {
            keystone.close();
            keystone = null;
        }
    }

    @Override
    public long context_alloc() {
        return HypervisorFactory.context_alloc();
    }

    @Override
    public void context_save(long context) {
        hypervisor.context_save(context);
    }

    @Override
    public void context_restore(long context) {
        hypervisor.context_restore(context);
    }

    @Override
    public void context_free(long context) {
        HypervisorFactory.free(context);
    }

    private static final String[] CPU_FEATURE_KEYS = {
        "floatingpoint",
        "neon",
        "neon_fp16",
        "neon_hpfp",
        "arm64",
        "armv8_crc32",
        "armv8_1_atomics",
        "armv8_2_fhm",
        "armv8_2_sha3",
        "armv8_2_sha512",
        "armv8_3_compnum",
        "armv8_gpi",
        "ucnormal_mem",
        "arm.AdvSIMD",
        "arm.AdvSIMD_HPFPCvt",
        "arm.FP_SyncExceptions",
        "arm.FEAT_AES",
        "arm.FEAT_AFP",
        "arm.FEAT_BF16",
        "arm.FEAT_BTI",
        "arm.FEAT_CRC32",
        "arm.FEAT_CSSC",
        "arm.FEAT_CSV2",
        "arm.FEAT_CSV3",
        "arm.FEAT_DIT",
        "arm.FEAT_DotProd",
        "arm.FEAT_DPB",
        "arm.FEAT_DPB2",
        "arm.FEAT_EBF16",
        "arm.FEAT_ECV",
        "arm.FEAT_FCMA",
        "arm.FEAT_FHM",
        "arm.FEAT_FlagM",
        "arm.FEAT_FlagM2",
        "arm.FEAT_FP16",
        "arm.FEAT_FPAC",
        "arm.FEAT_FPACCOMBINE",
        "arm.FEAT_FRINTTS",
        "arm.FEAT_HBC",
        "arm.FEAT_I8MM",
        "arm.FEAT_JSCVT",
        "arm.FEAT_LRCPC",
        "arm.FEAT_LRCPC2",
        "arm.FEAT_LSE",
        "arm.FEAT_LSE2",
        "arm.FEAT_PACIMP",
        "arm.FEAT_PAuth",
        "arm.FEAT_PAuth2",
        "arm.FEAT_PMULL",
        "arm.FEAT_RDM",
        "arm.FEAT_RPRES",
        "arm.FEAT_SB",
        "arm.FEAT_SHA1",
        "arm.FEAT_SHA256",
        "arm.FEAT_SHA3",
        "arm.FEAT_SHA512",
        "arm.FEAT_SME",
        "arm.FEAT_SME2",
        "arm.FEAT_SME_F64F64",
        "arm.FEAT_SME_I16I64",
        "arm.FEAT_SPECRES",
        "arm.FEAT_SPECRES2",
        "arm.FEAT_SSBS",
        "arm.FEAT_WFxT",
    };

    private static final Map<String, Integer> CPU_FEATURES;
    static {
        Map<String, Integer> map = new HashMap<>();
        for (String key : CPU_FEATURE_KEYS) {
            int val = HypervisorFactory.sysctlInt("hw.optional." + key);
            if (val >= 0) {
                map.put(key, val);
            }
        }
        CPU_FEATURES = Collections.unmodifiableMap(map);
    }

    @Override
    public Map<String, Integer> getCpuFeatures() {
        return CPU_FEATURES;
    }
}
