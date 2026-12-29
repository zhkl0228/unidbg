package com.github.unidbg.arm.backend.hypervisor;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.backend.*;
import com.github.unidbg.arm.backend.HypervisorFactory;
import com.github.unidbg.debugger.BreakPoint;
import com.github.unidbg.debugger.BreakPointCallback;
import com.github.unidbg.pointer.UnidbgPointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

import java.io.File;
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

    @Override
    public void mem_map(long address, long size, int perms) throws BackendException {
        super.mem_map(address, size, perms);
        onMemoryChanged(address, size);
    }

    @Override
    public void mem_map_file(long address, long size, int perms, File file, long offset, FileChanges changes) throws BackendException {
        super.mem_map_file(address, size, perms, file, offset, changes);
        onMemoryChanged(address, size);
    }

    @Override
    protected void mapHostMemory(long address, long size, int perms, long hostAddress, boolean shared) {
        super.mapHostMemory(address, size, perms, hostAddress, shared);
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

    /**
     * The permissions a page has while the code hook closes it, or again its own: no change of the guest's memory.
     */
    private void protectPages(long address, long size, int perms) {
        super.mem_protect(address, size, perms);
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
        updateStepWindow();
    }

    @Override
    public BreakPoint addBreakPoint(long address, BreakPointCallback callback, boolean thumb) {
        if (thumb) {
            throw new IllegalStateException();
        }
        int freeSlot = -1;
        for (int i = 0; i < breakpoints.length; i++) {
            if (isBreakPoint(breakpoints[i], address)) {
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
            if (isBreakPoint(breakpoints[i], address)) {
                breakpoints[i] = null;
                hypervisor.disable_hw_breakpoint(i);
                return true;
            }
        }
        return false;
    }

    @Override
    public void handleUnknownException(int ec, long esr, long far, long virtualAddress) {
        log.warn("handleUnknownException ec=0x{}, virtualAddress=0x{}, esr=0x{}, far=0x{}", Integer.toHexString(ec), Long.toHexString(virtualAddress), Long.toHexString(esr), Long.toHexString(far));
    }

    private long lastHitPointAddress = -1;

    @Override
    public boolean handleException(long esr, long far, long elr, long cpsr) {
        try {
            boolean handled = dispatchException(esr, far, elr, cpsr);
            if (deferredStep >= 0) {
                throw new IllegalStateException("The step recorded at the breakpoint at pc=0x" + Long.toHexString(deferredStep) +
                        " left for an exception other than the breakpoint: esr=0x" + Long.toHexString(esr) + ", elr=0x" + Long.toHexString(elr));
            }
            return handled;
        } finally {
            deferredStep = -1;
            updateStepWindow();
        }
    }

    @Override
    public boolean onCodeStep(long address) {
        pcWritten = false;
        ((CodeHookEscaper) steppingHandler).hookStep(address, false);
        if (!visitorStack.isEmpty()) { // a breakpoint steps over: its next step goes through handleException
            updateStepWindow();
        }
        return !takePcWritten();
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
            int record = Hypervisor.STEP_RING_CONTROL_SIZE + first * Hypervisor.STEP_RECORD_SIZE;
            for (int i = 0; i < count && steppingHandler == escaper; i++, record += Hypervisor.STEP_RECORD_SIZE) {
                replayRecord = record;
                long pc = stepRing.getLong(record + Hypervisor.STEP_RECORD_PC);
                if (i == count - 1 && escaper.afterDebugger && hasBreakPoint(pc) && isInDebugRange(pc)) { // its exception comes next
                    deferredStep = pc;
                } else {
                    escaper.callback.hook(this, pc, 4, escaper.user);
                }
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
            replayRecord = Hypervisor.STEP_RING_CONTROL_SIZE + record * Hypervisor.STEP_RECORD_SIZE;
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
     * handleException, which opens its page or moves the window, as does every step a single step counts.
     */
    private void updateStepWindow() {
        long begin = 0;
        long end = 0;
        if (steppingHandler instanceof CodeHookEscaper && visitorStack.isEmpty() && singleStep <= 0) {
            CodeHookEscaper escaper = (CodeHookEscaper) steppingHandler;
            if (escaper.begin > escaper.end) {
                end = -1L; // unsigned, so every address but the last
            } else if (escaper.mapped) {
                begin = escaper.begin;
                end = escaper.end + 1;
            } else if (escaper.lastPage >= 0) {
                begin = Math.max(escaper.lastPage, escaper.begin);
                end = Math.min(escaper.lastPage + escaper.pageSize, escaper.end + 1);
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
    protected void onRunStart() {
        if (steppingHandler instanceof CodeHookEscaper) {
            ((CodeHookEscaper) steppingHandler).onRunStart();
        }
        updateStepWindow();
    }

    private boolean dispatchException(long esr, long far, final long elr, long cpsr) {
        pcWritten = false;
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
                onInstruction(ARMEmulator.EXCP_BKPT, bkpt, cpsr); // the debugger may go on behind it
                return true;
            }
            case EC_SOFTWARESTEP:
                onSoftwareStep(esr, elr, cpsr);
                return true;
            case EC_BREAKPOINT:
                lastHitPointAddress = elr;
                handleBreakpoint(esr, elr);
                return true;
            case EC_UNKNOWN: // unicorn reports an undefined instruction as EXCP_UDEF, which the handler emulates or throws for
                onInstruction(ARMEmulator.EXCP_UDEF, 0, cpsr);
                return true;
            case EC_INSNABORT:
                if (steppingHandler instanceof CodeHookEscaper && ((CodeHookEscaper) steppingHandler).onInsnAbort(elr, cpsr)) {
                    return true;
                }
                throw handleAbort(ec, esr, far, elr);
            case EC_DATAABORT:
                throw handleAbort(ec, esr, far, elr);
            case EC_SYSTEMREGISTERTRAP:
                return handleSystemRegisterTrap(esr, elr, cpsr);
            default:
                throw new UnsupportedOperationException("handleException ec=0x" + Integer.toHexString(ec) + ", esr=0x" + Long.toHexString(esr) +
                        ", far=0x" + Long.toHexString(far) + ", elr=0x" + Long.toHexString(elr) + ", cpsr=0x" + Long.toHexString(cpsr));
        }
    }

    /**
     * An instruction the interrupt hook answers for. When it goes on behind it, that is a step, the exception of which
     * comes before the next one.
     */
    private void onInstruction(int intno, int swi, long cpsr) {
        notifyInterruptHook(intno, swi);
        if (pcWritten) {
            hypervisor.reg_set_spsr_el1(cpsr & ~Hypervisor.PSTATE$SS);
        }
    }

    private void handleBreakpoint(long esr, long elr) {
        SteppingHandler before = steppingHandler;
        callPointHooks(elr, false);
        if (hasBreakPoint(elr)) {
            notifyDebugEvent(esr, elr);
        }
        callPointHooks(elr, true);
        if (deferredStep >= 0) {
            long recorded = deferredStep;
            deferredStep = -1;
            if (recorded != elr) {
                throw new IllegalStateException("The step recorded at the breakpoint at pc=0x" + Long.toHexString(recorded) +
                        " left for the breakpoint at pc=0x" + Long.toHexString(elr));
            }
            if (steppingHandler == before) { // the code hook is still there: it sees the step after the callback
                CodeHookEscaper escaper = (CodeHookEscaper) before;
                escaper.callback.hook(this, elr, 4, escaper.user);
            }
        }
        if (takePcWritten()) {
            return;
        }
        stepOverBreakpoint(elr);
        if (steppingHandler != before && steppingHandler instanceof CodeHookEscaper && ((CodeHookEscaper) steppingHandler).isInRange(elr)) {
            // A code hook the callback added sees the instruction, as on unicorn2: its step exception comes first
            hookedAtBreakPoint = elr;
            hypervisor.reg_set_spsr_el1(hypervisor.reg_read_nzcv() & ~Hypervisor.PSTATE$SS);
        }
    }

    /**
     * The breakpoint whose callback added the code hook, which sees its instruction: see
     * {@link #handleBreakpoint(long, long)}. -1 for none.
     */
    private long hookedAtBreakPoint = -1;

    /**
     * The pc of the step the guest recorded at a breakpoint, -1 for none: the code hook, added after the debugger, sees
     * it after the breakpoint's callback, as unicorn2 calls them in the order they were added, see
     * {@link #handleBreakpoint(long, long)}. It is called with the registers as they are, which nothing ran between, but
     * for what the callback wrote.
     */
    private long deferredStep = -1;

    /**
     * The instruction under the breakpoint and the point hooks at the address, if the callbacks left any there, runs with
     * them off, and they go back after.
     */
    private void stepOverBreakpoint(long address) {
        for (int i = 0; i < breakpoints.length; i++) {
            HypervisorBreakPoint bp = breakpoints[i];
            if (bp != null && bp.getAddress() == address) {
                bp.disable(hypervisor);
                visitorStack.push(new BreakPointRestorer(i, bp));
                step();
            }
        }
    }

    /**
     * Puts the breakpoint back whose instruction ran, unless it was removed meanwhile.
     */
    private class BreakPointRestorer extends ExceptionVisitor {
        private final int slot;
        private final HypervisorBreakPoint breakPoint;
        BreakPointRestorer(int slot, HypervisorBreakPoint breakPoint) {
            this.slot = slot;
            this.breakPoint = breakPoint;
        }
        @Override
        boolean onException(Hypervisor hypervisor, int ec, long address) {
            suspend();
            return false;
        }
        @Override
        void suspend() {
            if (breakpoints[slot] == breakPoint) {
                breakPoint.install(hypervisor);
            }
        }
        @Override
        boolean resume() {
            if (breakpoints[slot] != breakPoint) {
                return false;
            }
            breakPoint.disable(hypervisor);
            visitorStack.push(this);
            return true;
        }
    }

    private boolean hasBreakPoint(long address) {
        for (HypervisorBreakPoint bp : breakpoints) {
            if (isBreakPoint(bp, address)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isBreakPoint(HypervisorBreakPoint bp, long address) {
        return bp != null && bp.getAddress() == address && !(bp instanceof PointHook);
    }

    /**
     * A code hook on one instruction, which has a hardware breakpoint of its own: unlike the {@link CodeHookEscaper} it
     * does not have the code around run by steps, and there can be several.
     */
    private class PointHook extends HypervisorBreakPoint implements UnHook {
        private final int slot;
        private final CodeHook hook;
        private final Object user;
        private final boolean afterDebugger = debugCallback != null;
        PointHook(int slot, long address, CodeHook hook, Object user) {
            super(slot, address, null);
            this.slot = slot;
            this.hook = hook;
            this.user = user;
        }
        @Override
        public void unhook() {
            if (breakpoints[slot] == this) {
                breakpoints[slot] = null;
                disable(hypervisor);
            }
        }
    }

    /**
     * Calls the point hooks at the address, those before the debugger or those after it, as unicorn2 calls them all in the
     * order they were added.
     */
    private void callPointHooks(long address, boolean afterDebugger) {
        for (HypervisorBreakPoint bp : breakpoints.clone()) {
            if (bp instanceof PointHook && bp.getAddress() == address && ((PointHook) bp).afterDebugger == afterDebugger) {
                ((PointHook) bp).hook.hook(this, address, INS_SIZE, ((PointHook) bp).user);
            }
        }
    }

    /**
     * @return whether a slot was free for it
     */
    private boolean addPointHook(CodeHook callback, long address, Object userData) {
        for (int i = 0; i < breakpoints.length; i++) {
            if (breakpoints[i] == null) {
                PointHook hook = new PointHook(i, address, callback, userData);
                hook.install(hypervisor);
                breakpoints[i] = hook;
                callback.onAttach(hook);
                return true;
            }
        }
        return false;
    }

    /**
     * A callback wrote the pc, since the exception or the step being handled began: see {@link #takePcWritten()}.
     */
    private boolean pcWritten;

    /**
     * Whether a callback of the exception or the step being handled wrote the pc. As on unicorn2 the instruction it
     * stopped before then does not run: the code goes on at the pc written, which takes its step exception first
     * when the code runs by steps, for the code hook or the single step to see it.
     */
    private boolean takePcWritten() {
        if (!pcWritten) {
            return false;
        }
        pcWritten = false;
        hypervisor.reg_set_spsr_el1(hypervisor.reg_read_nzcv() & ~Hypervisor.PSTATE$SS);
        return true;
    }

    private static final int FSC_ALIGNMENT = 0x21;
    private static final int FSC_TRANSLATION = 0x04;
    private static final int FSC_PERMISSION = 0x0c;

    /**
     * An abort of an access EL0 made at far, to memory no page maps, which is reported as unicorn reports an access to
     * unmapped memory, to the {@link EventMemHook}, or to a page whose permissions do not allow it, which unicorn reports
     * to no such hook, or an alignment fault, which unicorn raises as EXCP_DATA_ABORT for an exclusive. Gives the exception
     * to throw, the run stopped at the instruction.
     */
    private GuestFaultException handleAbort(int ec, long esr, long far, long pc) {
        EventMemHook.UnmappedType type;
        if (ec == EC_INSNABORT) {
            type = EventMemHook.UnmappedType.Fetch;
        } else {
            type = ((esr >> 6) & 1) != 0 ? EventMemHook.UnmappedType.Write : EventMemHook.UnmappedType.Read; // ISS.WnR
        }
        if (ec != EC_INSNABORT && (esr & 0x3f) == FSC_ALIGNMENT) {
            return GuestFaultException.unaligned(type, far, pc);
        }
        int fsc = (int) (esr & 0x3c); // the fault status code, without the level
        boolean mapped = tables.isMapped(far); // a permission fault at a page EL1 alone reaches is one of unmapped memory
        if (fsc != FSC_TRANSLATION && fsc != FSC_PERMISSION || mapped && fsc == FSC_TRANSLATION) {
            throw new UnsupportedOperationException("handleException ec=0x" + Integer.toHexString(ec) + ", esr=0x" + Long.toHexString(esr) +
                    ", far=0x" + Long.toHexString(far) + ", mapped=" + mapped + ", pc=0x" + Long.toHexString(pc));
        }
        if (mapped) {
            return GuestFaultException.denied(type, far, pc);
        }
        int size = 4;
        long value = 0;
        if (ec != EC_INSNABORT) {
            DataAccess access = DataAccess.of(this, true, esr, far, pc);
            size = access.size;
            value = access.value;
        }
        if (eventMemHookNotifier != null) {
            eventMemHookNotifier.notify(type, far, size, value);
        }
        return GuestFaultException.unmapped(type, far, size, pc);
    }

    /**
     * An MRS or MSR the guest's EL1 trapped. EL0 reads the counters itself, as CNTKCTL_EL1 lets it, and the native code
     * answers CNTPCT_EL0, which the hypervisor traps. An ID register is undefined for EL0, which a CPU with FEAT_IDST, as
     * Apple's are, reports here and any other as EC_UNKNOWN.
     */
    private boolean handleSystemRegisterTrap(long esr, long elr, long cpsr) {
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
        if (isRead && Op0 == 3 && Op1 == 0 && CRn == 0) {
            onInstruction(ARMEmulator.EXCP_UDEF, 0, cpsr);
            return true;
        }
        throw new UnsupportedOperationException("EC_SYSTEMREGISTERTRAP elr=0x" + Long.toHexString(elr) + ", isRead=" + isRead + ", CRm=" + CRm + ", CRn=" + CRn + ", Op1=" + Op1 + ", Op2=" + Op2 + ", Op0=" + Op0 + ", Rt=" + Rt + ", esr=0x" + Long.toHexString(esr));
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
                callback.onAttach(() -> {
                    if (watchpoints[slot] == wp) {
                        watchpoints[slot] = null;
                        hypervisor.uninstall_watchpoint(slot);
                        updateWatchRing();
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
            mapEl1(Hypervisor.STEP_RING_CONTROL, Hypervisor.STEP_RING_CONTROL_SIZE + Hypervisor.STEP_RING_SIZE, false);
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
        /**
         * @param breaks whether the single step ends here.
         */
        abstract void onSoftwareStep(long spsr, long address, boolean breaks);
    }

    /**
     * Steps through the hooked range and fast-forwards outside it. The native code keeps the exclusive monitor the
     * step exceptions clear: see {@link Hypervisor#step_on()}.
     */
    private class CodeHookEscaper extends SteppingHandler implements UnHook {
        private final CodeHook callback;
        private final long begin;
        private final long end;
        private final Object user;
        /**
         * Added after the debugger: see {@link #hookStep(long, boolean)}.
         */
        private final boolean afterDebugger = debugCallback != null;
        private int reentrySlot = -1;
        private final int pageSize = Stage1PageTables.GRANULE;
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
         * when the code leaves the range: the few pages run between two exits instead of the whole range.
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
                this.mapped = ((end & ~pageMask) - mapBase) / pageSize < Hypervisor.STEP_RING_CONTROL_SIZE - STEP_RING_MAP;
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
         * Gives the pages, sorted, their permissions with or without execute, by runs of adjacent pages alike.
         */
        private void protect(Collection<Long> pages, boolean executable) {
            long runBegin = -1;
            long runEnd = -1;
            int runPerms = 0;
            for (long page : pages) {
                int perms = pagePerms.get(page);
                if (page != runEnd || perms != runPerms) {
                    if (runBegin >= 0) {
                        protectPages(runBegin, runEnd - runBegin, executable ? runPerms : runPerms & ~UnicornConst.UC_PROT_EXEC);
                    }
                    runBegin = page;
                    runPerms = perms;
                }
                runEnd = page + pageSize;
            }
            if (runBegin >= 0) {
                protectPages(runBegin, runEnd - runBegin, executable ? runPerms : runPerms & ~UnicornConst.UC_PROT_EXEC);
            }
        }
        private void openPage(long page) {
            Integer perms = pagePerms.get(page);
            if (perms != null && openPages.add(page)) {
                protectPages(page, pageSize, perms);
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
                    protectPages(page, pageSize, perms & ~UnicornConst.UC_PROT_EXEC);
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
        void onSoftwareStep(long spsr, long address, boolean breaks) {
            UnidbgPointer pointer = UnidbgPointer.pointer(emulator, address);
            if (pointer == null) {
                hypervisor.reg_set_spsr_el1(spsr | Hypervisor.PSTATE$SS);
                return;
            }
            if (!notifyCallback(address, breaks) || takePcWritten()) {
                return;
            }
            hypervisor.step_on();
        }
        /**
         * @return true to keep stepping, false when a fast-forward has been set up
         */
        private boolean notifyCallback(long address, boolean breaks) {
            if (isInRange(address)) {
                long page = address & ~pageMask;
                if (page != lastPage) {
                    openPage(page);
                    lastPage = page;
                }
                report(address, breaks);
                return true;
            }
            if (breaks) {
                onBreak(address);
                if (!pcWritten) {
                    stepOverBreakpoint(address);
                }
                return true; // the next step finds what the callback left
            }
            return singleStep > 0 || !tryFastForward();
        }
        /**
         * Unicorn stops when the pc reaches the until address, before running or hooking it; here the svc there
         * runs to stop the emulation, so it is left out.
         */
        private void report(long address, boolean breaks) {
            if (address != until - INS_SIZE) {
                hookStep(address, breaks);
            }
        }
        /**
         * Calls the hook for the instruction at the address, about to run. As unicorn2 calls the code hooks and the
         * debugger in the order they were added, a hook added after the debugger comes after a breakpoint there:
         * its callback runs here, and the breakpoint steps over as at its trap, see
         * {@link #handleBreakpoint(long, long)}. The hook still sees the instruction when the callback moved the
         * pc. Added before the debugger, the hook comes first anyway: the breakpoint traps as the instruction runs.
         *
         * @param breaks whether a single step ends here, which finds a breakpoint there too.
         */
        void hookStep(long address, boolean breaks) {
            boolean hit = address == hookedAtBreakPoint; // the breakpoint already hit
            hookedAtBreakPoint = -1;
            breaks |= afterDebugger && !hit && hasBreakPoint(address) && isInDebugRange(address);
            if (breaks) {
                callPointHooks(address, false);
            }
            if (breaks && afterDebugger) {
                onBreak(address);
            }
            if (steppingHandler == this) { // the callback did not remove it
                callback.hook(HypervisorBackend64.this, address, 4, user);
            }
            if (breaks && !afterDebugger) {
                onBreak(address);
            }
            if (breaks) {
                callPointHooks(address, true);
            }
            if (breaks && !pcWritten) {
                stepOverBreakpoint(address);
            }
        }
        private void onBreak(long address) {
            debugCallback.onBreak(HypervisorBackend64.this, address, INS_SIZE, debugUserData);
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
        /**
         * The run may start within the range, and be of another thread than the last one, whose return to the range a
         * fast-forward waits for: it runs by steps until it is out of the range.
         */
        void onRunStart() {
            endFastForward();
            visitorStack.removeIf(visitor -> visitor instanceof FastForward);
            step();
        }
        private boolean tryFastForwardToAddress(long target) {
            for (int i = 0; i < breakpoints.length; i++) {
                if (breakpoints[i] == null) {
                    reentrySlot = i;
                    visitorStack.push(new FastForward(i, target));
                    HypervisorBreakPoint bp = new HypervisorBreakPoint(i, target, null);
                    bp.install(hypervisor);
                    breakpoints[i] = bp;
                    hypervisor.enable_single_step(false);
                    return true;
                }
            }
            return false;
        }
        /**
         * Goes on stepping at the breakpoint at the target, in the slot.
         */
        private class FastForward extends ExceptionVisitor {
            private final int slot;
            private final long target;
            private boolean suspended;
            FastForward(int slot, long target) {
                this.slot = slot;
                this.target = target;
            }
            @Override
            boolean onException(Hypervisor hypervisor, int ec, long address) {
                if (reentrySlot != slot) {
                    return false; // the fast-forward already ended through an instruction abort
                }
                endFastForward();
                boolean arrived = ec == EC_BREAKPOINT && address == target; // else at a breakpoint on the way
                if (arrived) {
                    // Not run yet: the breakpoint returns through the guest's exception vector with
                    // SPSR.SS set, so stepping on runs it before the first step exception
                    report(address, false);
                }
                step();
                takePcWritten();
                return arrived;
            }
            @Override
            void suspend() {
                suspended = reentrySlot == slot;
                endFastForward();
            }
            @Override
            boolean resume() {
                return suspended && steppingHandler == CodeHookEscaper.this && !tryFastForwardToAddress(target);
            }
        }
        /**
         * An instruction fetch from a closed page. It is code coming into the range from outside, either returning or
         * called back, which ran without steps: with PSTATE.SS clear the step exception comes before the instruction
         * runs and reports it. Or a run that a callback started closed the page the code runs by steps in: with
         * PSTATE.SS still set the instruction, which was reported, runs first.
         */
        boolean onInsnAbort(long address, long spsr) {
            long page = address & ~pageMask;
            if (!pagePerms.containsKey(page) || openPages.contains(page)) {
                return false;
            }
            endFastForward();
            openPage(page);
            step();
            hypervisor.reg_set_spsr_el1(spsr);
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
        if (begin == end && addPointHook(callback, begin, userData)) {
            return;
        }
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
        // As unicorn stops there, the svc at the until address is no instruction to count, see CodeHookEscaper.report.
        // Nor is, again, that of the breakpoint whose callback added the code hook, see handleBreakpoint
        boolean counted = singleStep > 0 && address != until - INS_SIZE && address != hookedAtBreakPoint;
        boolean breaks = counted && --singleStep == 0;
        if (steppingHandler != null) {
            steppingHandler.onSoftwareStep(spsr, address, breaks);
        } else if (breaks) {
            hypervisor.enable_single_step(false);
            callPointHooks(address, false);
            notifyDebugEvent(esr, address);
            callPointHooks(address, true);
            // A breakpoint there hit with the single step, which finds it: as on unicorn2 it does not hit again as its
            // instruction runs
            if (!takePcWritten()) {
                stepOverBreakpoint(address);
            }
        } else if (singleStep > 0) {
            hypervisor.reg_set_spsr_el1(spsr | Hypervisor.PSTATE$SS);
        } else {
            hypervisor.enable_single_step(false);
        }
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
                    case Arm64Const.UC_ARM64_REG_PC:
                        hypervisor.reg_set_pc64(value.longValue());
                        pcWritten = true;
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
                    case Arm64Const.UC_ARM64_REG_FPSR:
                    case Arm64Const.UC_ARM64_REG_FPCR:
                        hypervisor.reg_set_fp_status(regId == Arm64Const.UC_ARM64_REG_FPCR, value.longValue() & 0xffffffffL);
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
                    case Arm64Const.UC_ARM64_REG_TPIDR_EL0:
                        return hypervisor.reg_read_tpidr_el0();
                    case Arm64Const.UC_ARM64_REG_TPIDRRO_EL0:
                        return hypervisor.reg_read_tpidrro_el0();
                    case Arm64Const.UC_ARM64_REG_FPSR:
                    case Arm64Const.UC_ARM64_REG_FPCR:
                        return hypervisor.reg_read_fp_status(regId == Arm64Const.UC_ARM64_REG_FPCR);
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
    protected void writeMemory(long address, byte[] bytes) throws BackendException {
        checkNotReplaying("mem_write address=0x" + Long.toHexString(address));
        super.writeMemory(address, bytes);
    }

    @Override
    public void emu_stop() throws BackendException {
        checkNotReplaying("emu_stop");
        super.emu_stop();
    }

    @Override
    public boolean isReentrant() {
        return true;
    }

    /**
     * The others run on the vCPU as the guest left it for the callback. What the run was in the middle of is taken back
     * for them, to find the hooks and the breakpoints as any run does, and done again after them, unless a hook or a
     * breakpoint that is gone meanwhile was what it was for. A code hook set meanwhile sees the run go on. A single step
     * counts the instructions of all of them.
     */
    @Override
    public Runnable suspendRun() {
        checkNotReplaying("suspend_run");
        boolean stepping = hypervisor.is_stepping();
        long run = hypervisor.suspend_run();
        List<ExceptionVisitor> visitors = suspendVisitors();
        CodeHookEscaper escaper = (CodeHookEscaper) steppingHandler;
        hypervisor.enable_single_step(escaper != null || singleStep > 0);

        long until = this.until;
        long lastHitPointAddress = this.lastHitPointAddress;
        long deferredStep = this.deferredStep;
        boolean pcWritten = this.pcWritten;
        this.deferredStep = -1;
        return () -> {
            suspendVisitors(); // of the last run, which none goes on with
            boolean step = singleStep > 0;
            if (steppingHandler != null) {
                step = steppingHandler != escaper || stepping;
                if (steppingHandler == escaper) { // else its pages are gone, or were closed as it was added
                    escaper.closeOpenPages(); // the page the run steps in, if it does, opens as it goes on there
                }
            }
            for (ExceptionVisitor visitor : visitors) {
                step |= visitor.resume();
            }
            hypervisor.resume_run(run, step);

            this.until = until;
            this.lastHitPointAddress = lastHitPointAddress;
            this.deferredStep = deferredStep;
            this.pcWritten = pcWritten;
            updateStepWindow();
        };
    }

    /**
     * @return the visitors that waited, the first one to wait first.
     */
    private List<ExceptionVisitor> suspendVisitors() {
        List<ExceptionVisitor> visitors = new ArrayList<>();
        while (!visitorStack.isEmpty()) {
            ExceptionVisitor visitor = visitorStack.pop();
            visitor.suspend();
            visitors.add(0, visitor);
        }
        return visitors;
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
    protected byte[] addSoftBreakPoint(long address, boolean thumb) {
        return Arm64Svc.assembleBrk(0);
    }

    @Override
    public synchronized void destroy() throws BackendException {
        super.destroy();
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
