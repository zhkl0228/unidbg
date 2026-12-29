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

    /** The exceptions of dynarmic up to this one are for instructions that are undefined, reserved or unpredictable. */
    private static final int LAST_EXCEPTION_UNDEFINED = 2;
    private static final int EXCEPTION_BREAKPOINT = 8;

    @Override
    public boolean handleExceptionRaised(long pc, int exception) {
        if (exception == EXCEPTION_BREAKPOINT) {
            boolean breakPoint = liftBreakPoint(pc);
            boolean done = false;
            try {
                interruptHookNotifier.notifyCallSVC(this, ARMEmulator.EXCP_BKPT, 0);
                done = true;
                return breakPoint;
            } finally {
                if (breakPoint && !done) { // A callback threw, and the instruction does not run: the breakpoint goes back
                    rearmBreakPoint();
                }
            }
        }
        if (exception <= LAST_EXCEPTION_UNDEFINED) {
            undefinedInstruction();
            return false;
        }
        try {
            emulator.attach().debug("Dynarmic exception=" + exception);
        } catch (Exception e) {
            e.printStackTrace(System.err);
        }
        return false;
    }

    @Override
    public void undefinedInstruction() {
        interruptHookNotifier.notifyCallSVC(this, ARMEmulator.EXCP_UDEF, 0);
    }

    @Override
    public void breakPointStepped() {
        rearmBreakPoint();
    }

    @Override
    public boolean liftSkippedBreakPoint(long pc) {
        return liftBreakPoint(pc);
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
    public void onMemoryFailed(int type, long address, int size, long value) {
        if (eventMemHookNotifier != null) {
            eventMemHookNotifier.notify(this, type, address, size, value);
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
            interrupted = dynarmic.emu_start(begin);
        } catch (DynarmicException e) {
            throw toBackendException(e);
        }
    }

    private static final String UNDECODED = "Dynarmic cannot decode the instruction at pc=0x";

    /**
     * The native code tells in words what faults, see abort_access and fail_at in dynarmic.cpp.
     */
    private static BackendException toBackendException(DynarmicException e) {
        if (String.valueOf(e.getMessage()).startsWith(UNDECODED)) { // the guest runs on a CPU that does not know it either
            String pc = e.getMessage().substring(UNDECODED.length()).split("[ :]")[0];
            return GuestFaultException.undefined(e, Long.parseUnsignedLong(pc, 16));
        }
        String[] words = String.valueOf(e.getMessage()).split(": address=0x|, size=");
        switch (words[0]) {
            case "Invalid memory read":
                return toFault(e, GuestFaultException.Kind.UNMAPPED, EventMemHook.UnmappedType.Read, words[1]);
            case "Invalid memory write":
                return toFault(e, GuestFaultException.Kind.UNMAPPED, EventMemHook.UnmappedType.Write, words[1]);
            case "Invalid memory fetch":
                return toFault(e, GuestFaultException.Kind.UNMAPPED, EventMemHook.UnmappedType.Fetch, words[1]);
            case "Read from non-readable memory":
                return toFault(e, GuestFaultException.Kind.DENIED, EventMemHook.UnmappedType.Read, words[1]);
            case "Write to write-protected memory":
                return toFault(e, GuestFaultException.Kind.DENIED, EventMemHook.UnmappedType.Write, words[1]);
            case "Fetch from non-executable memory":
                return toFault(e, GuestFaultException.Kind.DENIED, EventMemHook.UnmappedType.Fetch, words[1]);
            default:
                return new BackendException(e);
        }
    }

    private static GuestFaultException toFault(DynarmicException e, GuestFaultException.Kind kind, EventMemHook.UnmappedType access, String address) {
        return new GuestFaultException(e.getMessage(), e, kind, access, Long.parseUnsignedLong(address, 16));
    }

    private boolean interrupted;

    @Override
    public void emu_interrupt() {
        dynarmic.emu_interrupt();
    }

    @Override
    public boolean isInterrupted() {
        return interrupted;
    }

    @Override
    public boolean isReentrant() {
        return true;
    }

    /**
     * The run suspended keeps its registers, as the others have their own: see {@link Dynarmic#suspend_run()}.
     */
    @Override
    public Runnable suspendRun() {
        checkNotReplaying("suspend_run");
        try {
            dynarmic.suspend_run();
        } catch (DynarmicException e) {
            throw new BackendException(e);
        }
        long until = this.until;
        Runnable lift = suspendLift();
        return () -> {
            lift.run();
            this.until = until;
            dynarmic.resume_run();
        };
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
        super.destroy();
    }

    @Override
    public byte[] mem_read(long address, long size) throws BackendException {
        if (readSize > 0 && address == readAddress && size == readSize) { // The bytes of the read replayed
            byte[] bytes = new byte[readSize];
            for (int i = 0; i < readSize; i++) {
                bytes[i] = (byte) (readValue >>> (i * 8));
            }
            return hideBreakPoints(address, bytes);
        }
        try {
            return hideBreakPoints(address, dynarmic.mem_read(address, (int) size));
        } catch (DynarmicException e) {
            throw new MemoryAccessException("mem_read", address, size, e);
        }
    }

    @Override
    public long mem_read_value(long address, int size) throws BackendException {
        if (size != 1 && size != 2 && size != 4 && size != 8) {
            throw new IllegalArgumentException("Invalid scalar size: " + size);
        }
        if (readSize > 0 && address == readAddress && size == readSize) { // The value of the read replayed
            return hideBreakPoints(address, size, readValue);
        }
        try {
            return hideBreakPoints(address, size, dynarmic.mem_read_value(address, size));
        } catch (DynarmicException e) {
            throw new MemoryAccessException("mem_read", address, size, e);
        }
    }

    @Override
    protected void writeMemory(long address, byte[] bytes) throws BackendException {
        checkNotReplaying("mem_write address=0x" + Long.toHexString(address));
        try {
            dynarmic.mem_write(address, bytes);
        } catch (DynarmicException e) {
            throw new MemoryAccessException("mem_write", address, bytes.length, e);
        }
    }

    @Override
    public void mem_map(long address, long size, int perms) throws BackendException {
        mapHostMemory(address, size, perms, 0, false);
    }

    @Override
    protected void mapHostMemory(long address, long size, int perms, long hostAddress, boolean shared) {
        try {
            dynarmic.mem_map(address, size, perms, hostAddress);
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
        /**
         * The order it was added in, among the code hooks and the debugger: see {@link #onStep(long, int)}.
         */
        final long sequence = hookSequence++;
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

    /**
     * The next number of the order the code hooks and the debugger are added in: see {@link #onStep(long, int)}.
     */
    private long hookSequence;

    private DebugHook debugHook;
    /**
     * The order the debugger was added in, among the code hooks: see {@link #onStep(long, int)}.
     */
    private long debugSequence = -1;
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
        debugSequence = hookSequence++;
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
        boolean replayable = !debugged && codeHooks.length > 0;
        for (HookedCode hooked : codeHooks) {
            ranges[i++] = hooked.begin;
            ranges[i++] = hooked.end;
            replayable &= hooked.replayable;
        }
        if (debugged) {
            ranges[i++] = debugBegin;
            ranges[i] = debugEnd;
        }
        if (replayable) {
            installStepRing();
        }
        dynarmic.set_code_ranges(ranges, replayable);
    }

    private void installStepRing() {
        if (stepRing == null) {
            stepRing = ByteBuffer.allocateDirect(STEP_RING_RECORDS * Dynarmic.STEP_RECORD_SIZE).order(ByteOrder.nativeOrder());
            dynarmic.set_step_ring(stepRing);
        }
    }

    /**
     * The records of the step ring: enough that the call into Java for them costs next to nothing a step.
     */
    private static final int STEP_RING_RECORDS = 1024;

    /**
     * The step ring, made with the first hook that just looks: see {@link Dynarmic#set_step_ring(ByteBuffer)}.
     */
    private ByteBuffer stepRing;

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

    /**
     * Calls the hooks for the steps and the accesses recorded, each as the instruction saw the registers: see
     * {@link #recorded(int)}. A hook added meanwhile is called for the records after, when it just looks; otherwise for
     * the records after these.
     */
    @Override
    public void onSteps(int count) {
        try {
            for (int i = 0, record = 0; i < count; i++, record += Dynarmic.STEP_RECORD_SIZE) {
                replayRecord = record;
                long kind = stepRing.getLong(record + Dynarmic.STEP_RECORD_KIND);
                int size = (int) (kind >>> 8);
                switch ((int) (kind & 0xff)) {
                    case Dynarmic.RECORD_STEP:
                        replayStep(stepRing.getLong(record + Dynarmic.STEP_RECORD_PC), size);
                        break;
                    case Dynarmic.RECORD_READ:
                        replayRead(stepRing.getLong(record + Dynarmic.STEP_RECORD_ADDRESS), size, stepRing.getLong(record + Dynarmic.STEP_RECORD_VALUE));
                        break;
                    case Dynarmic.RECORD_WRITE:
                        replayWrite(stepRing.getLong(record + Dynarmic.STEP_RECORD_ADDRESS), size, stepRing.getLong(record + Dynarmic.STEP_RECORD_VALUE));
                        break;
                    default:
                        throw new IllegalStateException("Unknown step ring record: kind=0x" + Long.toHexString(kind) + ", " + replayedPc());
                }
            }
        } finally {
            replayRecord = -1;
        }
    }

    private void replayStep(long pc, int size) {
        if (pc == until - 4) { // As onStep has it
            return;
        }
        for (HookedCode hooked : codeHooks) {
            if (hooked.replayable && !hooked.removed && covers(hooked.begin, hooked.end, pc)) {
                hooked.callback.hook(this, pc, size, hooked.user);
            }
        }
    }

    private void replayRead(long address, int size, long value) {
        readAddress = address;
        readSize = size;
        readValue = value;
        try {
            for (HookedMemory hooked : memoryHooks) {
                if (hooked.readHook != null && hooked.replayable && !hooked.removed && covers(hooked.begin, hooked.end, address)) {
                    hooked.readHook.hook(this, address, size, hooked.user);
                }
            }
        } finally {
            readSize = 0;
        }
    }

    private void replayWrite(long address, int size, long value) {
        for (HookedMemory hooked : memoryHooks) {
            if (hooked.writeHook != null && hooked.replayable && !hooked.removed && covers(hooked.begin, hooked.end, address)) {
                hooked.writeHook.hook(this, address, size, value, hooked.user);
            }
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
     * A hook that just looks writes no register nor memory and does not stop the emulation: the step or the access it
     * sees has run, and others after it.
     */
    protected final void checkNotReplaying(String what) {
        if (replaying()) {
            throw new IllegalStateException("A replayed step cannot change the state, " + what + ": " + replayedPc());
        }
    }

    /**
     * As unicorn2 calls its code hooks and the debugger: in the order they were added. The debugger breaks when the
     * single step runs out or at a soft breakpoint. A hook added by a code hook is called from the next instruction
     * on, one the debugger adds from this one, as on unicorn2.
     */
    @Override
    public boolean onStep(long pc, int size) {
        if (pc == until - 4) { // The svc the run stops at, before which unicorn stops
            return false;
        }
        boolean lifted = liftBreakPoint(pc);
        boolean done = false;
        try {
            long added = hookSequence; // the hooks the code hooks before the debugger add
            for (HookedCode hooked : codeHooks) {
                if (hooked.sequence < debugSequence && !hooked.removed && covers(hooked.begin, hooked.end, pc)) {
                    hooked.callback.hook(this, pc, size, hooked.user);
                }
            }
            long debuggerAdded = hookSequence;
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
            for (HookedCode hooked : codeHooks) {
                if (hooked.sequence > debugSequence && (hooked.sequence < added || hooked.sequence >= debuggerAdded) &&
                        !hooked.removed && covers(hooked.begin, hooked.end, pc)) {
                    hooked.callback.hook(this, pc, size, hooked.user);
                }
            }
            done = true;
            return lifted;
        } finally {
            if (lifted && !done) { // A hook threw, and the instruction does not run: the breakpoint goes back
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

    /**
     * A read or a write hook and the memory it covers.
     */
    private final class HookedMemory implements UnHook {
        final ReadHook readHook;
        final WriteHook writeHook;
        final long begin;
        final long end;
        final Object user;
        final boolean replayable;
        boolean removed;

        HookedMemory(ReadHook readHook, WriteHook writeHook, long begin, long end, Object user) {
            this.readHook = readHook;
            this.writeHook = writeHook;
            this.begin = begin;
            this.end = end;
            this.user = user;
            this.replayable = readHook != null ? readHook instanceof ReplayableReadHook : writeHook instanceof ReplayableWriteHook;
        }

        @Override
        public void unhook() {
            if (!removed) {
                removed = true;
                HookedMemory[] hooks = new HookedMemory[memoryHooks.length - 1];
                int i = 0;
                for (HookedMemory hooked : memoryHooks) {
                    if (hooked != this) {
                        hooks[i++] = hooked;
                    }
                }
                memoryHooks = hooks;
                updateMemoryHooks();
            }
        }
    }

    /**
     * The read and write hooks in the order they were added: each change makes a new array, as {@link #codeHooks}.
     */
    private HookedMemory[] memoryHooks = new HookedMemory[0];

    @Override
    public void hook_add_new(ReadHook callback, long begin, long end, Object user_data) {
        addMemoryHook(new HookedMemory(callback, null, begin, end, user_data));
        callback.onAttach(memoryHooks[memoryHooks.length - 1]);
    }

    @Override
    public void hook_add_new(WriteHook callback, long begin, long end, Object user_data) {
        addMemoryHook(new HookedMemory(null, callback, begin, end, user_data));
        callback.onAttach(memoryHooks[memoryHooks.length - 1]);
    }

    private void addMemoryHook(HookedMemory hooked) {
        HookedMemory[] hooks = Arrays.copyOf(memoryHooks, memoryHooks.length + 1);
        hooks[memoryHooks.length] = hooked;
        memoryHooks = hooks;
        updateMemoryHooks();
    }

    /**
     * Tells the native code the memory the read and write hooks cover. While every one just looks, a
     * {@link ReplayableReadHook} or {@link ReplayableWriteHook}, the accesses are recorded, for the hooks to be called
     * after, a ring of records at a time: see {@link #onSteps(int)}.
     */
    private void updateMemoryHooks() {
        int reads = exactFaults ? 1 : 0;
        boolean replayable = exactFaults || memoryHooks.length > 0;
        for (HookedMemory hooked : memoryHooks) {
            if (hooked.readHook != null) {
                reads++;
            }
            replayable &= hooked.replayable;
        }
        long[] readRanges = new long[reads * 2];
        long[] writeRanges = new long[(memoryHooks.length + (exactFaults ? 1 : 0) - reads) * 2];
        int r = 0, w = 0;
        if (exactFaults) {
            readRanges[r++] = NO_MEMORY;
            readRanges[r++] = NO_MEMORY;
        }
        for (HookedMemory hooked : memoryHooks) {
            if (hooked.readHook != null) {
                readRanges[r++] = hooked.begin;
                readRanges[r++] = hooked.end;
            } else {
                writeRanges[w++] = hooked.begin;
                writeRanges[w++] = hooked.end;
            }
        }
        if (replayable) {
            installStepRing();
        }
        dynarmic.set_memory_hooks(readRanges, writeRanges, replayable);
    }

    /**
     * An address that has no memory in 32-bit or in 64-bit code.
     */
    private static final long NO_MEMORY = -1L;

    private boolean exactFaults;

    /**
     * While there are read or write hooks, whichever memory they cover, the JIT stores each register before each access,
     * see set_memory_hooks in dynarmic.cpp: otherwise it leaves out those that the same block writes again later. That
     * takes about a third more time.
     */
    @Override
    public void enableExactFaults() {
        if (!exactFaults) {
            exactFaults = true;
            updateMemoryHooks();
        }
    }

    /**
     * Calls the read or write hooks for an access, as unicorn does: in the order they were added.
     */
    @Override
    public void onMemoryAccess(boolean write, long address, int size, long value) {
        for (HookedMemory hooked : memoryHooks) {
            if (hooked.removed || !covers(hooked.begin, hooked.end, address)) {
                continue;
            }
            if (write) {
                if (hooked.writeHook != null) {
                    hooked.writeHook.hook(this, address, size, value, hooked.user);
                }
            } else if (hooked.readHook != null) {
                hooked.readHook.hook(this, address, size, hooked.user);
            }
        }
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
