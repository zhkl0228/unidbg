package com.github.unidbg.arm.backend;

import com.alibaba.fastjson.util.IOUtils;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.backend.dynarmic.Dynarmic;
import com.github.unidbg.arm.backend.dynarmic.DynarmicCallback;
import com.github.unidbg.arm.backend.dynarmic.DynarmicException;
import com.github.unidbg.arm.backend.dynarmic.EventMemHookNotifier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

public abstract class DynarmicBackend extends FastBackend implements Backend, DynarmicCallback {

    private static final Logger log = LoggerFactory.getLogger(DynarmicBackend.class);

    protected final Dynarmic dynarmic;

    protected DynarmicBackend(Emulator<?> emulator, Dynarmic dynarmic) throws BackendException {
        super(emulator);
        this.dynarmic = dynarmic;
        try {
            this.dynarmic.setDynarmicCallback(this);
        } catch (DynarmicException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public final boolean handleInterpreterFallback(long pc, int num_instructions) {
        interruptHookNotifier.notifyCallSVC(this, ARMEmulator.EXCP_UDEF, 0);
        return false;
    }

    private static final int EXCEPTION_BREAKPOINT = 8;

    @Override
    public boolean handleExceptionRaised(long pc, int exception) {
        if (exception == EXCEPTION_BREAKPOINT) {
            boolean breakPoint = liftBreakPoint(pc);
            interruptHookNotifier.notifyCallSVC(this, ARMEmulator.EXCP_BKPT, 0);
            return breakPoint;
        }
        try {
            emulator.attach().debug("Dynarmic exception=" + exception);
        } catch (Exception e) {
            e.printStackTrace(System.err);
        }
        return false;
    }

    @Override
    public void breakPointStepped() {
        rearmBreakPoint();
    }

    @Override
    protected boolean keepsBreakPoints() {
        return true;
    }

    @Override
    protected void invalidateCode(long address, int size) {
        dynarmic.invalidate_cache_range(address, size);
    }

    @Override
    public void handleMemoryReadFailed(long vaddr, int size) {
        if (eventMemHookNotifier != null) {
            eventMemHookNotifier.handleMemoryReadFailed(this, vaddr, size);
        }
    }

    @Override
    public void handleMemoryWriteFailed(long vaddr, int size) {
        if (eventMemHookNotifier != null) {
            eventMemHookNotifier.handleMemoryWriteFailed(this, vaddr, size);
        }
    }

    @Override
    public final void switchUserMode() {
        // Only user-mode is emulated, there is no emulation of any other privilege levels.
    }

    @Override
    public final void enableVFP() {
    }

    protected long until;

    @Override
    public final synchronized void emu_start(long begin, long until, long timeout, long count) throws BackendException {
        if (log.isDebugEnabled()) {
            log.debug("emu_start begin=0x{}, until=0x{}, timeout={}, count={}", Long.toHexString(begin), Long.toHexString(until), timeout, count);
        }
        this.until = until + 4;
        try {
            dynarmic.emu_start(begin);
        } catch (DynarmicException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void emu_stop() throws BackendException {
        checkNotReplaying("emu_stop");
        try {
            dynarmic.emu_stop();
        } catch (DynarmicException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void destroy() {
        IOUtils.close(dynarmic);
    }

    @Override
    public byte[] mem_read(long address, long size) throws BackendException {
        try {
            return hideBreakPoints(address, dynarmic.mem_read(address, (int) size));
        } catch (DynarmicException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public long mem_read_value(long address, int size) throws BackendException {
        if (size != 1 && size != 2 && size != 4 && size != 8) {
            throw new IllegalArgumentException("Invalid scalar size: " + size);
        }
        try {
            return hideBreakPoints(address, size, dynarmic.mem_read_value(address, size));
        } catch (DynarmicException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void mem_write(long address, byte[] bytes) throws BackendException {
        checkNotReplaying("mem_write address=0x" + Long.toHexString(address));
        try {
            dynarmic.mem_write(address, bytes);
        } catch (DynarmicException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void mem_map(long address, long size, int perms) throws BackendException {
        try {
            dynarmic.mem_map(address, size, perms);
        } catch (DynarmicException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void mem_protect(long address, long size, int perms) throws BackendException {
        try {
            dynarmic.mem_protect(address, size, perms);
        } catch (DynarmicException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void mem_unmap(long address, long size) throws BackendException {
        try {
            dynarmic.mem_unmap(address, size);
        } catch (DynarmicException e) {
            throw new BackendException(e);
        }
    }

    private EventMemHookNotifier eventMemHookNotifier;

    @Override
    public void hook_add_new(EventMemHook callback, int type, Object user_data) {
        if (eventMemHookNotifier != null) {
            throw new IllegalStateException();
        } else {
            eventMemHookNotifier = new EventMemHookNotifier(callback, type, user_data);
        }
    }

    protected InterruptHookNotifier interruptHookNotifier;

    @Override
    public void hook_add_new(InterruptHook callback, Object user_data) {
        if (interruptHookNotifier != null) {
            throw new IllegalStateException();
        } else {
            interruptHookNotifier = new InterruptHookNotifier(callback, user_data);
        }
    }

    /**
     * A code hook and the code it covers.
     */
    private final class HookedCode implements UnHook {
        final CodeHook callback;
        final long begin;
        final long end;
        final Object user;
        final boolean replayable;
        boolean removed;

        HookedCode(CodeHook callback, long begin, long end, Object user) {
            this.callback = callback;
            this.begin = begin;
            this.end = end;
            this.user = user;
            this.replayable = callback instanceof ReplayableCodeHook;
        }

        @Override
        public void unhook() {
            if (!removed) {
                removed = true;
                HookedCode[] hooks = new HookedCode[codeHooks.length - 1];
                int i = 0;
                for (HookedCode hooked : codeHooks) {
                    if (hooked != this) {
                        hooks[i++] = hooked;
                    }
                }
                codeHooks = hooks;
                updateCodeRanges();
            }
        }
    }

    /**
     * As unicorn has them, end is inclusive and begin > end covers every address.
     */
    private static boolean covers(long begin, long end, long address) {
        return Long.compareUnsigned(begin, end) > 0 || (Long.compareUnsigned(address, begin) >= 0 && Long.compareUnsigned(address, end) <= 0);
    }

    /**
     * The code hooks in the order they were added. Each change makes a new array: a hook that adds or removes one
     * changes the hooks of the next instruction.
     */
    private HookedCode[] codeHooks = new HookedCode[0];

    private DebugHook debugHook;
    private Object debugUser;
    private long debugBegin;
    private long debugEnd;
    private boolean fastDebug = true;
    private int singleStep;

    @Override
    public void hook_add_new(CodeHook callback, long begin, long end, Object user_data) {
        HookedCode hooked = new HookedCode(callback, begin, end, user_data);
        HookedCode[] hooks = Arrays.copyOf(codeHooks, codeHooks.length + 1);
        hooks[codeHooks.length] = hooked;
        codeHooks = hooks;
        updateCodeRanges();
        callback.onAttach(hooked);
    }

    @Override
    public void debugger_add(DebugHook callback, long begin, long end, Object user_data) {
        debugHook = callback;
        debugUser = user_data;
        debugBegin = begin;
        debugEnd = end;
        updateCodeRanges();
        callback.onAttach(() -> {
            if (debugHook == callback) {
                debugHook = null;
                updateCodeRanges();
            }
        });
    }

    @Override
    public void setSingleStep(int singleStep) {
        this.singleStep = singleStep;
        dynarmic.set_single_step(singleStep > 0);
    }

    /**
     * With the fast debug off the debugger sees every instruction it covers, which then runs by a step.
     */
    @Override
    public void setFastDebug(boolean fastDebug) {
        this.fastDebug = fastDebug;
        updateCodeRanges();
    }

    /**
     * Tells the native code what runs by steps: the code the code hooks cover, and the code the debugger covers while
     * the fast debug is off. While only {@link ReplayableCodeHook}s cover code, the steps are recorded, for the hooks
     * to be called after, a ring of steps at a time: see {@link #onSteps(int)}.
     */
    private void updateCodeRanges() {
        boolean debugged = !fastDebug && debugHook != null;
        long[] ranges = new long[codeHooks.length * 2 + (debugged ? 2 : 0)];
        int i = 0;
        boolean replayable = recordsSteps() && !debugged && codeHooks.length > 0;
        for (HookedCode hooked : codeHooks) {
            ranges[i++] = hooked.begin;
            ranges[i++] = hooked.end;
            replayable &= hooked.replayable;
        }
        if (debugged) {
            ranges[i++] = debugBegin;
            ranges[i] = debugEnd;
        }
        dynarmic.set_code_ranges(ranges);
        if (recordsSteps()) {
            if (replayable && stepRing == null) {
                stepRing = ByteBuffer.allocateDirect(STEP_RING_RECORDS * Dynarmic.STEP_RECORD_SIZE).order(ByteOrder.nativeOrder());
            }
            dynarmic.set_step_ring(replayable ? stepRing : null);
        }
    }

    /**
     * Whether the native code can record the steps of the code {@link ReplayableCodeHook}s cover: ARM64 only.
     */
    protected abstract boolean recordsSteps();

    /**
     * The records of the step ring: enough that the call into Java for them costs next to nothing a step.
     */
    private static final int STEP_RING_RECORDS = 1024;

    /**
     * The step ring, made with the first {@link ReplayableCodeHook}: see {@link Dynarmic#set_step_ring}.
     */
    private ByteBuffer stepRing;

    /**
     * The offset in {@link #stepRing} of the record being replayed, -1 when none is: the registers come from it.
     */
    private int replayRecord = -1;

    /**
     * Calls the code hooks for the steps recorded, each as the instruction saw the registers: see
     * {@link #recorded(int)}. A hook added meanwhile is called for the steps after, when it is a
     * {@link ReplayableCodeHook}; otherwise for the steps after these.
     */
    @Override
    public void onSteps(int count) {
        try {
            for (int i = 0, record = 0; i < count; i++, record += Dynarmic.STEP_RECORD_SIZE) {
                long pc = stepRing.getLong(record + Dynarmic.STEP_RECORD_PC);
                if (pc == until - 4) { // As onStep has it
                    continue;
                }
                replayRecord = record;
                for (HookedCode hooked : codeHooks) {
                    if (hooked.replayable && !hooked.removed && covers(hooked.begin, hooked.end, pc)) {
                        hooked.callback.hook(this, pc, 4, hooked.user);
                    }
                }
            }
        } finally {
            replayRecord = -1;
        }
    }

    protected final boolean replaying() {
        return replayRecord >= 0;
    }

    /**
     * A register of the step being replayed, by its index in a record: see {@link Dynarmic#STEP_RECORD_WORDS}.
     */
    protected final long recorded(int index) {
        return stepRing.getLong(replayRecord + index * 8);
    }

    protected final String replayedPc() {
        return "pc=0x" + Long.toHexString(stepRing.getLong(replayRecord + Dynarmic.STEP_RECORD_PC));
    }

    /**
     * A {@link ReplayableCodeHook} writes no register nor memory and does not stop the emulation: the step it sees has
     * run, and others after it.
     */
    protected final void checkNotReplaying(String what) {
        if (replaying()) {
            throw new IllegalStateException("A replayed step cannot change the state, " + what + ": " + replayedPc());
        }
    }

    /**
     * As unicorn calls its code hooks: the debugger first, which breaks when the single step runs out or at a soft
     * breakpoint, then the code hooks.
     */
    @Override
    public boolean onStep(long pc, int size) {
        if (pc == until - 4) { // The svc the run stops at, before which unicorn stops
            return false;
        }
        boolean lifted = liftBreakPoint(pc);
        boolean hooked = false;
        try {
            boolean stepped = singleStep > 0 && --singleStep == 0;
            if (stepped) {
                dynarmic.set_single_step(false);
            }
            DebugHook debugHook = this.debugHook;
            if (stepped && debugHook != null) {
                debugHook.onBreak(this, pc, size, debugUser); // Finds the breakpoint there, if any
            } else if (lifted) {
                interruptHookNotifier.notifyCallSVC(this, ARMEmulator.EXCP_BKPT, 0); // The hit, as its trap reports it
            } else if (!fastDebug && debugHook != null && covers(debugBegin, debugEnd, pc)) {
                debugHook.hook(this, pc, size, debugUser);
            }
            hookCode(pc, size);
            hooked = true;
            return lifted;
        } finally {
            if (lifted && !hooked) { // A hook threw, and the instruction does not run: the breakpoint goes back
                rearmBreakPoint();
            }
        }
    }

    @Override
    public void hookCode(long pc, int size) {
        for (HookedCode hooked : codeHooks) {
            if (!hooked.removed && covers(hooked.begin, hooked.end, pc)) {
                hooked.callback.hook(this, pc, size, hooked.user);
            }
        }
    }

    @Override
    public void hook_add_new(ReadHook callback, long begin, long end, Object user_data) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void hook_add_new(WriteHook callback, long begin, long end, Object user_data) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void hook_add_new(BlockHook callback, long begin, long end, Object user_data) {
        throw new UnsupportedOperationException();
    }

    @Override
    public long context_alloc() {
        return dynarmic.context_alloc();
    }

    @Override
    public void context_free(long context) {
        Dynarmic.free(context);
    }

    @Override
    public void context_save(long context) {
        dynarmic.context_save(context);
    }

    @Override
    public void context_restore(long context) {
        dynarmic.context_restore(context);
    }

    @Override
    public long getMemAllocatedSize() {
        return dynarmic.getMemAllocatedSize();
    }

    @Override
    public long getMemResidentSize() {
        return dynarmic.getMemResidentSize();
    }
}
