package com.github.unidbg.arm.backend;

import com.alibaba.fastjson.util.IOUtils;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.backend.kvm.Kvm;
import com.github.unidbg.arm.backend.kvm.KvmCallback;
import com.github.unidbg.arm.backend.kvm.KvmException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.TreeMap;
import java.util.stream.Collectors;

public abstract class KvmBackend extends FastBackend implements Backend, KvmCallback {

    private static final Logger log = LoggerFactory.getLogger(KvmBackend.class);

    protected static final long REG_VBAR_EL1 = 0xf0000000L;
    /**
     * The vectors and what they call, see kvm.h.
     */
    private static final int EL1_CODE_SIZE = 0x4000;
    /**
     * EL1's data, where SP_EL1 points, see vectors.S. Far enough past the vector table to leave the page below it to the
     * trap whatever the page size of the host.
     */
    private static final long CONTROL = REG_VBAR_EL1 + 0x20000;
    private static final int CONTROL_WINDOW_BEGIN = 0x50;
    private static final int CONTROL_WINDOW_END = 0x58;
    private static final int CONTROL_RING_CUR = 0x60;
    private static final int CONTROL_RING_LIMIT = 0x68;
    private static final int CONTROL_STEPS_OUTSIDE = 0x70;
    private static final int CONTROL_STEPS_OUTSIDE_LIMIT = 0x78;
    private static final int CONTROL_EVERY_STEP = 0x80;
    private static final int CONTROL_WATCH_LIMIT = 0x88;
    private static final int CONTROL_STEPPED_OVER = 0xa8;
    /**
     * The trap's store, 16 bytes below SP_EL1, to a page stage 1 maps for EL1 and no region does.
     */
    private static final long MMIO_TRAP_ADDRESS = CONTROL - 0x10;
    /**
     * The step ring, see vectors.S: enough records that the exit for them costs next to nothing a step.
     */
    private static final long STEP_RING = REG_VBAR_EL1 + 0x100000;
    private static final int STEP_RING_RECORDS = 1024;
    private static final int STEP_RECORD_SIZE = 0x120;
    private static final int STEP_RECORD_PC = 32;
    private static final int STEP_RECORD_KIND = 34;
    private static final long RECORD_STEP = 0;
    private static final long RECORD_WATCH = 1;
    private static final long RECORD_POST = 2;
    /**
     * What the borders of the memory for new pages are multiples of: see {@link #addPool(long, long)}.
     */
    private static final long POOL_ALIGNMENT = 0x2000000;
    private static final long STAGE1_TABLES = REG_VBAR_EL1 + POOL_ALIGNMENT;
    /**
     * The steps outside the window before the host turns the software step off: those of a call out of it, most of the
     * time, which cost less than the exits of turning it off and on again.
     */
    private static final int STEPS_OUTSIDE = 256;

    private static final int EC_AA32_SVC = 0x11;
    protected static final int EC_AA64_SVC = 0x15;
    private static final int EC_SOFTWARE_STEP = 0x32; // from a lower EL

    protected static final int FSC_TRANSLATION = 0x04;
    protected static final int FSC_PERMISSION = 0x0c;
    protected static final int FSC_ALIGNMENT = 0x21;

    protected final Kvm kvm;
    private final int pageSize;

    private int slotIndex; // the slots below are in use
    private final UserMemoryRegion[] slots;
    private final NavigableMap<Long, UserMemoryRegion> regions = new TreeMap<>(); // by their addresses
    protected final Stage1PageTables tables;
    private KernelPages kernelPages = KernelPages.NONE;

    protected KvmBackend(Emulator<?> emulator, Kvm kvm) throws BackendException {
        super(emulator);
        this.kvm = kvm;
        this.pageSize = Kvm.getPageSize();

        int maxSlots = kvm.getMaxSlots();
        if (log.isDebugEnabled()) {
            log.debug("init kvm backend kvm={}, maxSlots=0x{}, pageSize=0x{}", kvm, Integer.toHexString(maxSlots), Integer.toHexString(pageSize));
        }

        this.slots = new UserMemoryRegion[maxSlots];
        try {
            this.kvm.setKvmCallback(this);
        } catch (KvmException e) {
            throw new BackendException(e);
        }

        // The stage 1 tables of the vCPU, see create_kvm_cpu: past EL1's other pages, whose regions onInitialize adds after the
        // first mem_map, so that the pool with the tables does not reach them
        this.tables = new Stage1PageTables(new Stage1PageTables.HostMemory() {
            @Override
            public void map(long address, long size, long hostAddress) {
                mapPages(address, size, hostAddress);
            }
            @Override
            public void unmap(long address, long size) {
                unmapPages(address, size);
            }
            @Override
            public void setPhysicalAddress(long address, long size, long physicalAddress) {
                kvm.set_physical_address(address, size, physicalAddress);
            }
            @Override
            public void write(long address, byte[] bytes) {
                kvm.host_write(address, bytes);
            }
            @Override
            public void invalidateTlb() {
                kvm.invalidate_tlb();
            }
        }, pageSize, STAGE1_TABLES);
        // The page the trap's store goes to, which no region maps
        this.tables.mapEl1(MMIO_TRAP_ADDRESS & -Stage1PageTables.GRANULE, Stage1PageTables.GRANULE, false);
    }

    /**
     * As the kernel of the host tells: the CPU of a Raspberry Pi 4 has none.
     */
    @Override
    public boolean hasCryptoInstructions() {
        try {
            return Files.readAllLines(Paths.get("/proc/cpuinfo")).stream()
                    .anyMatch(line -> line.startsWith("Features") && Arrays.asList(line.split(" ")).contains("aes"));
        } catch (IOException e) {
            throw new BackendException(e);
        }
    }

    /**
     * EL1's control page, see vectors.S.
     */
    private ByteBuffer control;
    /**
     * The step ring, see vectors.S.
     */
    private ByteBuffer stepRing;

    /**
     * The pages only EL1 reaches: its code, vectors.S, its data, the control page, and the step ring.
     */
    @Override
    public void onInitialize() {
        super.onInitialize();

        int codeSize = Math.max(pageSize, EL1_CODE_SIZE);
        mapRegion(REG_VBAR_EL1, codeSize);
        tables.mapEl1(REG_VBAR_EL1, codeSize, true);
        mapRegion(CONTROL, pageSize);
        tables.mapEl1(CONTROL, pageSize, false);
        kvm.install_vectors();
        control = kvm.memory_buffer(CONTROL, pageSize);
        int ringSize = (STEP_RING_RECORDS * STEP_RECORD_SIZE + pageSize - 1) / pageSize * pageSize;
        mapRegion(STEP_RING, ringSize);
        tables.mapEl1(STEP_RING, ringSize, false);
        stepRing = kvm.memory_buffer(STEP_RING, ringSize);
        control.putLong(CONTROL_RING_CUR, STEP_RING);
        control.putLong(CONTROL_STEPS_OUTSIDE_LIMIT, STEPS_OUTSIDE);
    }

    /**
     * Whether code hooks, the debugger's single step and breakpoints that stay run here, by the software step.
     */
    protected abstract boolean stepsCode();

    /**
     * An exception EL0 took, which the trap reports: see vectors.S. With the software step on, the instruction EL0
     * returns to then has its step exception first after an SVC, which ran, and where the handler moved the pc to.
     * Back at the instruction an exception was for, whose step exception came before, if any, it runs first: the code
     * hooks the handler added see it here, as with unicorn a hook a breakpoint's callback adds sees the instruction.
     */
    @Override
    public final boolean handleException(long esr, long far, long elr, long spsr) {
        try {
            boolean handled = dispatchException(esr, far, elr, spsr);
            if (deferredStep >= 0) {
                throw new IllegalStateException("The step recorded at the soft breakpoint at pc=0x" + Long.toHexString(deferredStep) +
                        " left for an exception other than its trap: esr=0x" + Long.toHexString(esr) + ", elr=0x" + Long.toHexString(elr));
            }
            return handled;
        } catch (RuntimeException | Error e) { // the run ends, the instruction not done
            hookedPc = null;
            throw e;
        } finally {
            ranStepping = stepping;
            deferredStep = -1;
        }
    }

    /**
     * Whether the guest ran with the software step on up to the exception it left for: the steps replayed before it is
     * handled, see {@link #onSteps(int)}, may have turned it off or on since.
     */
    private boolean ranStepping;

    private boolean dispatchException(long esr, long far, long elr, long spsr) {
        int ec = (int) ((esr >> 26) & 0x3f);
        if (log.isDebugEnabled()) {
            log.debug("handleException syndrome=0x{}, far=0x{}, elr=0x{}, ec=0x{}, spsr=0x{}", Long.toHexString(esr), Long.toHexString(far), Long.toHexString(elr), Integer.toHexString(ec), Long.toHexString(spsr));
        }
        if (ec == EC_SOFTWARE_STEP) {
            onSoftwareStep(elr);
            return true;
        }
        if (ec == EC_INSNABORT) {
            if (tables.open(far)) { // code run by steps, coming back from outside: it runs by steps again
                stepOn();
                kvm.set_spsr_ss(ranStepping); // stepping, its step exception came before the fetch
                control.putLong(CONTROL_STEPS_OUTSIDE, STEPS_OUTSIDE);
                return true;
            }
            if (tables.executable(far)) { // the abort of a page closed until the steps replayed opened it: fetched again
                if (stepping) {
                    kvm.set_spsr_ss(ranStepping);
                }
                return true;
            }
        }
        HookedCode[] hooks = codeHooks;
        boolean handled = handleSyndrome(ec, esr, far, elr);
        if (stepping) {
            boolean reported = false;
            if (ec != EC_AA64_SVC && ec != EC_AA32_SVC && kvm.reg_read_pc64() == elr) {
                if (codeHooks != hooks && elr != until - 4) {
                    callAddedCodeHooks(hooks, elr);
                }
                reported = true;
            }
            kvm.set_spsr_ss(reported);
        }
        return handled;
    }

    private void callAddedCodeHooks(HookedCode[] before, long pc) {
        int size = codeSize(pc);
        for (HookedCode hooked : codeHooks) {
            if (size > 0 && !hooked.removed && covers(hooked.begin, hooked.end, pc) && !Arrays.asList(before).contains(hooked)) {
                hooked.callback.hook(this, pc, size, hooked.user);
            }
        }
    }

    /**
     * An exception EL0 took other than a software step and the instruction abort of a closed page: see
     * {@link #handleException(long, long, long, long)}.
     */
    protected abstract boolean handleSyndrome(int ec, long esr, long far, long elr);

    private int allocateSlot() {
        for (int i = slotIndex; i < slots.length; i++) {
            if (slots[i] == null) {
                return i;
            }
        }
        throw new BackendException("Allocate slot failed: slotIndex=" + slotIndex + ", maxSlots=" + slots.length);
    }

    @Override
    public final void mem_map(long address, long size, int perms) throws BackendException {
        if (KernelPages.contain(address)) {
            if (kernelPages != KernelPages.NONE) {
                throw new BackendException("Pages of the kernel mapped already: address=0x" + Long.toHexString(address));
            }
            kernelPages = new KernelPages(address, size);
            kvm.set_kernel_pages(address, kernelPages.getMemory());
            return;
        }
        tables.map(address, size, perms);
    }

    @Override
    protected void mapHostMemory(long address, long size, int perms, long hostAddress, boolean shared) {
        tables.map(address, size, perms, hostAddress, shared);
    }

    /**
     * The pages alone, of a region of their own, which stage 1 does not map.
     */
    private void mapRegion(long address, long size) {
        kvm.map_pages(address, size, addRegion(address, size, 0, false).hostAddress);
    }

    /**
     * @param hostAddress of memory that the host has, or 0 for new memory, which a pool has
     */
    private void mapPages(long address, long size, long hostAddress) {
        long end = address + size;
        if (hostAddress != 0) {
            for (UserMemoryRegion region : getRegions(address, end)) {
                if (region.pool) {
                    removeRegion(region, address, end);
                }
            }
            addRegion(address, size, hostAddress, false);
            kvm.map_pages(address, size, hostAddress);
            return;
        }
        for (long begin = address; begin < end; ) {
            List<UserMemoryRegion> regions = getRegions(begin, begin + 1);
            UserMemoryRegion region = regions.isEmpty() ? addPool(begin, end) : regions.get(0);
            long regionEnd = Math.min(end, region.end());
            kvm.map_pages(begin, regionEnd - begin, region.toHost(begin));
            begin = regionEnd;
        }
    }

    /**
     * A region for new pages up to the end, or to the next region, and for those that come around them later. KVM has 512 slots
     * before Linux 5.12, which are few when each mapping takes one, and each change of a slot costs some 0.1 ms.
     */
    private UserMemoryRegion addPool(long address, long end) {
        Map.Entry<Long, UserMemoryRegion> before = regions.lowerEntry(address);
        Long after = regions.higherKey(address);
        long begin = Math.max(address & -POOL_ALIGNMENT, before == null ? 0 : before.getValue().end());
        long poolEnd = Math.min((end + POOL_ALIGNMENT - 1) & -POOL_ALIGNMENT, after == null ? Long.MAX_VALUE : after);
        return addRegion(begin, poolEnd - begin, 0, true);
    }

    private UserMemoryRegion addRegion(long address, long size, long hostAddress, boolean pool) {
        int slot = allocateSlot();
        UserMemoryRegion region = new UserMemoryRegion(slot, address, size, kvm.set_user_memory_region(slot, address, size, hostAddress), pool);
        if (log.isDebugEnabled()) {
            log.debug("addRegion slot={}, address=0x{}, size=0x{}, hostAddress=0x{}, pool={}", slot, Long.toHexString(address), Long.toHexString(size), Long.toHexString(region.hostAddress), pool);
        }
        regions.put(address, region);
        slots[slot] = region;
        slotIndex = slot + 1;
        return region;
    }

    /**
     * Takes the range out of a region, whose memory before and after it becomes regions of their own. Not page by page: all
     * pages of the slot lose their stage 2 mappings.
     */
    private void removeRegion(UserMemoryRegion region, long begin, long end) {
        kvm.remove_user_memory_region(region.slot, region.address);
        regions.remove(region.address);
        slots[region.slot] = null;
        slotIndex = Math.min(slotIndex, region.slot);
        if (region.address < begin) {
            addRegion(region.address, begin - region.address, region.hostAddress, region.pool);
        }
        if (end < region.end()) {
            addRegion(end, region.end() - end, region.toHost(end), region.pool);
        }
    }

    /**
     * @return those that have memory in the range
     */
    private List<UserMemoryRegion> getRegions(long begin, long end) {
        Long first = regions.floorKey(begin);
        return regions.subMap(first == null ? begin : first, end).values().stream().filter(region -> region.end() > begin).collect(Collectors.toList());
    }

    @Override
    public final void mem_unmap(long address, long size) throws BackendException {
        tables.unmap(address, size);
    }

    private void unmapPages(long address, long size) {
        for (UserMemoryRegion region : getRegions(address, address + size)) {
            long begin = Math.max(address, region.address);
            long end = Math.min(address + size, region.end());
            kvm.unmap_pages(begin, end - begin, region.pool);
            if (!region.pool) {
                removeRegion(region, begin, end);
            }
        }
    }

    /**
     * Code that comes to run where code was before: see {@link #writeMemory(long, byte[])}.
     */
    @Override
    public final void mem_protect(long address, long size, int perms) throws BackendException {
        tables.protect(address, size, perms);
        if ((perms & UnicornConst.UC_PROT_EXEC) != 0) {
            removeJitCodeCache(address, address + size);
        }
    }

    /**
     * The CPU fetches the code written to an executable page, as unicorn runs it: the write goes through the data cache
     * alone, and the instruction cache may hold what was there before, fetched or prefetched, where the CPU would run it,
     * as the Cortex-A72 does, which keeps no coherence between the two.
     */
    @Override
    protected final void writeMemory(long address, byte[] bytes) throws BackendException {
        checkNotReplaying("mem_write address=0x" + Long.toHexString(address));
        if (KernelPages.contain(address)) {
            kernelPages.write(address, bytes);
            return;
        }
        checkMapped("mem_write", address, bytes.length);
        try {
            kvm.mem_write(address, bytes);
        } catch (KvmException e) {
            throw new MemoryAccessException("mem_write", address, bytes.length, e);
        }
        if (tables.holdsCode(address, bytes.length)) {
            kvm.invalidate_code(address, bytes.length);
        }
    }

    @Override
    public final byte[] mem_read(long address, long size) throws BackendException {
        if (readSize > 0 && address == readAddress && size == readSize) {
            byte[] bytes = new byte[readSize];
            for (int i = 0; i < readSize; i++) {
                bytes[i] = (byte) (readValue >>> (i * 8));
            }
            return bytes;
        }
        if (KernelPages.contain(address)) {
            return kernelPages.read(address, size);
        }
        checkMapped("mem_read", address, size);
        try {
            return hideBreakPoints(address, kvm.mem_read(address, (int) size));
        } catch (KvmException e) {
            throw new MemoryAccessException("mem_read", address, size, e);
        }
    }

    /**
     * The native code tells memory the host did not give: a page of the host larger than those of the guest also has some
     * that no page of mem_map is on.
     */
    private void checkMapped(String what, long address, long size) {
        if (pageSize > Stage1PageTables.GRANULE && !tables.isMapped(address, size)) {
            throw new MemoryAccessException(what, address, size, null);
        }
    }

    /**
     * The read being replayed, whose bytes {@link #mem_read(long, long)} gives as they were read: its address, size and
     * value; readSize is 0 when none is.
     */
    private long readAddress;
    private int readSize;
    private long readValue;

    /**
     * Calls a read hook for a replayed read of size bytes at the address, whose value is known: reading them gives them
     * as they were read.
     */
    protected final void replayRead(Runnable hook, long address, int size, long value) {
        readAddress = address;
        readSize = size;
        readValue = value;
        try {
            hook.run();
        } finally {
            readSize = 0;
        }
    }

    protected final void callSVC(long pc, int swi) {
        if (log.isDebugEnabled()) {
            log.debug("callSVC pc=0x{}, until=0x{}, swi={}", Long.toHexString(pc), Long.toHexString(until), swi);
        }
        if (pc == until) {
            emu_stop();
            return;
        }
        interruptHookNotifier.notifyCallSVC(this, ARMEmulator.EXCP_SWI, swi);
    }

    protected InterruptHookNotifier interruptHookNotifier;

    @Override
    public final void hook_add_new(InterruptHook callback, Object user_data) throws BackendException {
        if (interruptHookNotifier != null) {
            throw new IllegalStateException();
        } else {
            interruptHookNotifier = new InterruptHookNotifier(callback, user_data);
        }
    }

    protected long until;

    @Override
    public synchronized void emu_start(long begin, long until, long timeout, long count) throws BackendException {
        if (log.isDebugEnabled()) {
            log.debug("emu_start begin=0x{}, until=0x{}, timeout={}, count={}", Long.toHexString(begin), Long.toHexString(until), timeout, count);
        }

        this.until = until + 4;
        if (hookedPc != null) { // its hook stopped the last run too
            hookedPc = null;
            updateControl();
        }
        if (stepping && windowBegin == windowEnd && singleStep == 0 && !rearming && exclusiveSteps == 0) { // nothing to step any more
            stepOff();
        }
        ranStepping = stepping;
        try {
            interrupted = kvm.emu_start(begin);
        } catch (KvmException e) {
            throw new BackendException(e);
        }
        if (interrupted) {
            exclusiveLost = true;
            clearExclusive();
        }
    }

    /**
     * The callbacks run after the vCPU has left the guest, so the runs that they start take the same one. They find the hooks
     * and breakpoints as any run does, and nothing of what the run suspended was in the middle of: a breakpoint lifted for its
     * instruction, the steps to a store-exclusive, the pc that a hook wrote, the software step of the code it is in. It goes on
     * with these, and by steps when it did or when a hook set meanwhile has it do so. A single step counts the instructions of
     * all of them.
     */
    @Override
    public Runnable suspendRun() {
        checkNotReplaying("suspend_run");
        Runnable report = suspendReport();
        Runnable lift = suspendLift();
        boolean rearming = this.rearming;
        boolean stepping = this.stepping;
        boolean exclusiveLost = this.exclusiveLost;
        long exclusiveAddress = this.exclusiveAddress;
        int exclusiveSize = this.exclusiveSize;
        byte[] exclusiveValue = this.exclusiveValue;
        int exclusiveSteps = this.exclusiveSteps;
        Number hookedPc = this.hookedPc;
        boolean pcWritten = this.pcWritten;
        long until = this.until;
        long deferredStep = this.deferredStep;
        int deferredSize = this.deferredSize;
        long deferredAdded = this.deferredAdded;
        long run = kvm.suspend_run();

        this.rearming = false;
        clearExclusive();
        this.exclusiveSteps = 0;
        this.hookedPc = null;
        this.deferredStep = -1;
        updateControl();
        return () -> {
            if (this.rearming) { // the last run stopped at a breakpoint, whose instruction it does not go on with
                rearmBreakPoint();
            }
            lift.run();
            report.run();
            this.rearming = rearming;
            this.exclusiveLost = exclusiveLost;
            this.exclusiveAddress = exclusiveAddress;
            this.exclusiveSize = exclusiveSize;
            this.exclusiveValue = exclusiveValue;
            this.exclusiveSteps = exclusiveSteps;
            this.hookedPc = hookedPc;
            this.pcWritten = pcWritten;
            this.until = until;
            this.deferredStep = deferredStep;
            this.deferredSize = deferredSize;
            this.deferredAdded = deferredAdded;
            kvm.resume_run(run);
            if (stepping) {
                stepOn();
            }
            updateControl();
        };
    }

    /**
     * For the runs that a read or write hook starts, whose callbacks write the pc as any other does.
     *
     * @return what has the hooks go on being called for the access
     */
    protected abstract Runnable suspendReport();

    private boolean interrupted;

    @Override
    public void emu_interrupt() {
        kvm.emu_interrupt();
    }

    @Override
    public boolean isInterrupted() {
        return interrupted;
    }

    /**
     * The code left for {@link #emu_interrupt()} since its last store-exclusive that ran here: others may have run
     * between its load-exclusive and the next one, which cannot assume that the monitor held.
     */
    protected boolean exclusiveLost;

    /**
     * The exclusive monitor, which the step exceptions clear, as the last load-exclusive set it: its address, -1 for
     * none, size and the bytes it read.
     */
    protected long exclusiveAddress = -1;
    protected int exclusiveSize;
    protected byte[] exclusiveValue;

    /**
     * The steps left of those after a load-exclusive a watchpoint stopped, 0 for none.
     */
    private int exclusiveSteps;

    protected final void clearExclusive() {
        exclusiveAddress = -1;
    }

    /**
     * A load-exclusive runs: it sets the monitor to its address, its size and the bytes there, unless it faults.
     */
    protected final void loadExclusive(long address, int size) {
        clearExclusive();
        if ((address & (size - 1)) == 0 && !tables.denies(address, false)) {
            exclusiveAddress = address;
            exclusiveSize = size;
            exclusiveValue = kvm.mem_read(address, size);
        }
    }

    /**
     * A watchpoint stopped a load-exclusive: every instruction runs by a step up to the store-exclusive, which runs here, or
     * for this many. The step exceptions clear the exclusive monitor, which the guest steps over a watchpoint by, so the
     * store-exclusive would always fail, and the loop retry forever.
     */
    protected final void stepExclusive(int steps) {
        exclusiveSteps = steps;
        updateControl();
    }

    /**
     * One of the instructions after that load-exclusive is about to run by a step.
     */
    protected final void countExclusiveStep() {
        if (exclusiveSteps > 0 && --exclusiveSteps == 0) {
            updateControl();
        }
    }

    protected final void endExclusiveSteps() {
        if (exclusiveSteps > 0) {
            stepExclusive(0);
        }
    }

    @Override
    public final void emu_stop() throws BackendException {
        checkNotReplaying("emu_stop");
        try {
            kvm.emu_stop();
        } catch (KvmException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void destroy() throws BackendException {
        IOUtils.close(kvm);
        super.destroy();
    }

    private EventMemHook eventMemHook;
    private int eventMemHookType;
    private Object eventMemHookUser;

    @Override
    public void hook_add_new(EventMemHook callback, int type, Object user_data) throws BackendException {
        if (eventMemHook != null) {
            throw new IllegalStateException();
        }
        eventMemHook = callback;
        eventMemHookType = type;
        eventMemHookUser = user_data;
    }

    /**
     * An abort EL1 took for EL0 at far: to a page mem_map did not map, which is reported as unicorn reports an access to
     * unmapped memory, to the {@link EventMemHook}, or to a page whose permissions do not allow it, which unicorn reports
     * to no such hook, or an alignment fault, which unicorn raises as EXCP_DATA_ABORT for an exclusive. Gives the exception
     * to throw, the run stopped at the instruction.
     */
    protected final GuestFaultException handleAbort(int ec, long esr, long far) {
        long pc = kvm.reg_read_pc64();
        EventMemHook.UnmappedType type;
        if (ec == EC_INSNABORT) {
            type = EventMemHook.UnmappedType.Fetch;
        } else {
            type = ((esr >> 6) & 1) != 0 ? EventMemHook.UnmappedType.Write : EventMemHook.UnmappedType.Read; // ISS.WnR
        }
        if (ec == EC_DATAABORT && (esr & 0x3f) == FSC_ALIGNMENT) {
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
            DataAccess access = DataAccess.of(this, emulator.is64Bit(), esr, far, pc);
            size = access.size;
            value = access.value;
        }
        notifyUnmapped(type, far, size, value);
        return GuestFaultException.unmapped(type, far, size, pc);
    }

    /**
     * Reports an access to unmapped memory to the {@link EventMemHook}, as unicorn does.
     */
    protected final void notifyUnmapped(EventMemHook.UnmappedType type, long address, int size, long value) {
        int hookType;
        switch (type) {
            case Read:
                hookType = UnicornConst.UC_HOOK_MEM_READ_UNMAPPED;
                break;
            case Write:
                hookType = UnicornConst.UC_HOOK_MEM_WRITE_UNMAPPED;
                break;
            default:
                hookType = UnicornConst.UC_HOOK_MEM_FETCH_UNMAPPED;
                break;
        }
        if (eventMemHook != null && (eventMemHookType & hookType) != 0) {
            eventMemHook.hook(this, address, size, value, eventMemHookUser, type);
        }
    }

    /**
     * The guest records the accesses the watchpoints stop, for them to be replayed: see vectors.S.
     */
    protected final void setWatchRing(boolean on) {
        control.putLong(CONTROL_WATCH_LIMIT, on ? STEP_RING + (long) (STEP_RING_RECORDS - 2) * STEP_RECORD_SIZE : 0);
    }

    /**
     * Whether the exception being handled is of an instruction a watchpoint stopped, which raised it stepping over the
     * watchpoints: its accesses were reported, see vectors.S.
     */
    protected final boolean steppedOver() {
        return control.getLong(CONTROL_STEPPED_OVER) != 0;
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
         * The order it was added in, among the code hooks and the debugger: see {@link #hookStep(long, int, boolean)}.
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
                updateRanges();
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
     * The next number of the order the code hooks and the debugger are added in: see
     * {@link #hookStep(long, int, boolean)}.
     */
    private long hookSequence;

    private DebugHook debugHook;
    /**
     * The order the debugger was added in, among the code hooks: see {@link #hookStep(long, int, boolean)}.
     */
    private long debugSequence = -1;
    private Object debugUser;
    private long debugBegin;
    private long debugEnd;
    private boolean fastDebug = true;
    private int singleStep;
    /**
     * The instruction under a breakpoint lifted runs by a step, after which the breakpoint goes back: see
     * {@link #liftBreakPoint(long)}.
     */
    private boolean rearming;
    /**
     * The pc a read or write hook wrote, null for none: as on unicorn2, the instruction whose access it saw makes its
     * other accesses and writes its registers first. It runs by a step, unless the backend runs it, and the code goes on
     * at the pc written after it.
     */
    private Number hookedPc;
    /**
     * The software step is on: MDSCR_EL1.SS.
     */
    private boolean stepping;
    /**
     * The window, where the steps are reported, [windowBegin, windowEnd), empty with no code to step, and every address
     * with everywhere, but the last.
     */
    private long windowBegin;
    private long windowEnd;
    private boolean everywhere;

    @Override
    public void hook_add_new(CodeHook callback, long begin, long end, Object user_data) throws BackendException {
        if (!stepsCode()) {
            throw new UnsupportedOperationException();
        }
        HookedCode hooked = new HookedCode(callback, begin, end, user_data);
        HookedCode[] hooks = Arrays.copyOf(codeHooks, codeHooks.length + 1);
        hooks[codeHooks.length] = hooked;
        codeHooks = hooks;
        updateRanges();
        callback.onAttach(hooked);
    }

    @Override
    public void debugger_add(DebugHook callback, long begin, long end, Object user_data) {
        if (!stepsCode()) {
            return;
        }
        debugHook = callback;
        debugSequence = hookSequence++;
        debugUser = user_data;
        debugBegin = begin;
        debugEnd = end;
        updateRanges();
        callback.onAttach(() -> {
            if (debugHook == callback) {
                debugHook = null;
                updateRanges();
            }
        });
    }

    @Override
    public void setSingleStep(int singleStep) {
        if (!stepsCode()) {
            return;
        }
        this.singleStep = singleStep;
        updateControl();
    }

    /**
     * With the fast debug off the debugger sees every instruction it covers, which then runs by a step.
     */
    @Override
    public void setFastDebug(boolean fastDebug) {
        if (!stepsCode()) {
            return;
        }
        this.fastDebug = fastDebug;
        updateRanges();
    }

    @Override
    protected boolean keepsBreakPoints() {
        return stepsCode();
    }

    /**
     * Cleans the data cache of the code there to where the CPU fetches it, and drops what the instruction cache holds of
     * it: see {@link #writeMemory(long, byte[])}.
     */
    @Override
    protected void invalidateCode(long address, int size) {
        kvm.invalidate_code(address, size);
    }

    /**
     * A read or write hook wrote the pc: see {@link #hookedPc}.
     */
    protected final void accessPcWritten(Number pc) {
        hookedPc = pc;
        updateControl();
    }

    /**
     * The instruction whose access a hook saw ran: the code goes on at the pc the hook wrote, if it did, which takes its
     * step exception first when the code runs by steps.
     */
    protected final void takeAccessPc() {
        if (hookedPc != null) {
            Number pc = hookedPc;
            hookedPc = null;
            updateControl();
            reg_write(emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_PC : ArmConst.UC_ARM_REG_PC, pc);
            kvm.set_spsr_ss(false);
        }
    }

    /**
     * The instruction a breakpoint was lifted from runs by a step, after which it goes back.
     */
    private void rearmAfterStep() {
        rearming = true;
        updateControl();
    }

    /**
     * The code the code hooks cover, and the code the debugger covers while the fast debug is off, changed: it is the
     * window, and the executable pages it is on close while the software step is off. The pages the code runs on as it
     * goes on, opened, close too: it comes back by their instruction aborts.
     */
    private void updateRanges() {
        boolean debugged = !fastDebug && debugHook != null;
        long[] ranges = new long[(codeHooks.length + (debugged ? 1 : 0)) * 2];
        int i = 0;
        for (HookedCode hooked : codeHooks) {
            ranges[i++] = hooked.begin;
            ranges[i++] = hooked.end;
        }
        if (debugged) {
            ranges[i++] = debugBegin;
            ranges[i] = debugEnd;
        }
        everywhere = false;
        long begin = -1;
        long end = 0;
        for (i = 0; i < ranges.length; i += 2) {
            if (Long.compareUnsigned(ranges[i], ranges[i + 1]) > 0) {
                everywhere = true;
            } else {
                begin = Long.compareUnsigned(ranges[i], begin) < 0 ? ranges[i] : begin;
                end = Long.compareUnsigned(ranges[i + 1] + 1, end) > 0 ? ranges[i + 1] + 1 : end;
            }
        }
        if (everywhere) {
            begin = 0;
            end = -1;
        } else if (ranges.length == 0) {
            begin = 0;
        }
        windowBegin = begin;
        windowEnd = end;
        control.putLong(CONTROL_WINDOW_BEGIN, begin);
        control.putLong(CONTROL_WINDOW_END, end);
        tables.setClosing(everywhere ? new long[0] : ranges);
        updateControl();
    }

    /**
     * What the guest does with a step: records it while only {@link ReplayableCodeHook}s cover the window, as the hooks
     * are called after, a ring of steps at a time, see {@link #onSteps(int)}; leaves for every step while the debugger
     * counts them or a breakpoint is to go back, else for each step of the window. The software step goes on when every
     * instruction runs by a step. It goes off only where no instruction is half handled: at a step outside the window,
     * see {@link #onSoftwareStep(long)}, or before a run starts. Turned off here, the instruction a hook unhooking itself
     * saw would come back by the instruction abort of its page and be seen again.
     */
    private void updateControl() {
        boolean everyStep = singleStep > 0 || rearming || exclusiveSteps > 0 || hookedPc != null;
        boolean replayable = !everyStep && codeHooks.length > 0 && (fastDebug || debugHook == null);
        for (HookedCode hooked : codeHooks) {
            replayable &= hooked.replayable;
        }
        control.putLong(CONTROL_RING_LIMIT, replayable ? STEP_RING + (long) (STEP_RING_RECORDS - 1) * STEP_RECORD_SIZE : 0);
        control.putInt(CONTROL_EVERY_STEP, everyStep ? 1 : 0);
        if (everyStep || everywhere) {
            stepOn();
        }
    }

    private void stepOn() {
        if (!stepping) {
            kvm.set_stepping(true);
            stepping = true;
        }
    }

    /**
     * Turns the software step off, for the code to run outside the window, and closes the pages it opened.
     */
    private void stepOff() {
        kvm.set_stepping(false);
        stepping = false;
        tables.closeOpened();
    }

    /**
     * A step exception the guest left for, before the instruction at pc runs: see vectors.S. Unicorn stops at the
     * address the run is until, before it runs or hooks it; here the svc there runs to stop the run, so it is left out.
     */
    private void onSoftwareStep(long pc) {
        if (rearming) {
            rearming = false;
            rearmBreakPoint();
            updateControl();
        }
        if (hookedPc != null) {
            takeAccessPc();
            return;
        }
        boolean inWindow = Long.compareUnsigned(pc, windowBegin) >= 0 && Long.compareUnsigned(pc, windowEnd) < 0;
        int size = pc != until - 4 && tables.isMapped(pc) ? codeSize(pc) : 0; // else the fetch faults
        pcWritten = false;
        if (size > 0) {
            hookStep(pc, size, inWindow);
        }
        if (inWindow) {
            control.putLong(CONTROL_STEPS_OUTSIDE, STEPS_OUTSIDE);
        }
        if (pcWritten) { // the instruction at pc does not run: the one written takes its step exception first
            kvm.set_spsr_ss(false);
            return;
        }
        if (stepping && (singleStep > 0 || rearming || exclusiveSteps > 0 || everywhere || inWindow || control.getLong(CONTROL_STEPS_OUTSIDE) > 0)) {
            stepInstruction(pc);
        } else if (stepping) {
            stepOff();
        }
    }

    /**
     * As unicorn2 calls its code hooks and the debugger: in the order they were added, the code hooks in the window.
     * The debugger breaks when the single step runs out or at a soft breakpoint, which is lifted here for the hooks to
     * see the instruction under it, and goes back after it ran: the breakpoint hits once, as on unicorn2, not again
     * by its trap after the single step. A hook added by a code hook is called from the next instruction on, one the
     * debugger adds from this one, as on unicorn2.
     */
    private void hookStep(long pc, int size, boolean inWindow) {
        boolean lifted = liftBreakPoint(pc);
        boolean done = false;
        try {
            long added = hookSequence; // the hooks the code hooks before the debugger add
            if (inWindow) {
                for (HookedCode hooked : codeHooks) {
                    if (hooked.sequence < debugSequence && !hooked.removed && covers(hooked.begin, hooked.end, pc)) {
                        hooked.callback.hook(this, pc, size, hooked.user);
                    }
                }
            }
            long debuggerAdded = hookSequence;
            boolean stepped = singleStep > 0 && --singleStep == 0;
            if (stepped) {
                updateControl();
            }
            DebugHook debugHook = this.debugHook;
            if (stepped && debugHook != null) {
                debugHook.onBreak(this, pc, size, debugUser); // finds the breakpoint there, if any
            } else if (lifted) {
                interruptHookNotifier.notifyCallSVC(this, ARMEmulator.EXCP_BKPT, 0); // the hit, as its trap reports it
            } else if (!fastDebug && debugHook != null && covers(debugBegin, debugEnd, pc)) {
                debugHook.hook(this, pc, size, debugUser);
            }
            if (inWindow) {
                for (HookedCode hooked : codeHooks) {
                    if (hooked.sequence > debugSequence && (hooked.sequence < added || hooked.sequence >= debuggerAdded) &&
                            !hooked.removed && covers(hooked.begin, hooked.end, pc)) {
                        hooked.callback.hook(this, pc, size, hooked.user);
                    }
                }
            }
            done = true;
        } finally {
            if (lifted && done) {
                rearmAfterStep();
            } else if (lifted) { // a callback threw, and the instruction does not run: the breakpoint goes back
                rearmBreakPoint();
            }
        }
    }

    /**
     * The instruction at pc runs, with the software step on, and the step exception after it: unless it is one the step
     * exceptions change the running of, which runs here.
     */
    protected abstract void stepInstruction(long pc);

    /**
     * The size the code hooks see the instruction at pc with, of the step being handled or replayed, see
     * {@link #stepPstate()}: 0 when they do not see it, as unicorn2 does not hook an instruction its IT block skips.
     */
    protected abstract int codeSize(long pc);

    /**
     * The pstate EL0 has at the step being handled or replayed, before its instruction: SPSR_EL1.
     */
    protected final long stepPstate() {
        return replaying() ? recorded(STEP_RECORD_PC + 1) : kvm.reg_read_nzcv();
    }

    /**
     * A callback moved the pc, see {@link #pcWritten()}.
     */
    private boolean pcWritten;

    /**
     * A callback moved the pc: as on unicorn2, once the hooks of the instruction return, the instruction does not run,
     * and the one written takes its step exception first, for the hooks to see it.
     */
    protected final void pcWritten() {
        pcWritten = true;
    }

    /**
     * The offset in {@link #stepRing} of the record being replayed, -1 when none is: the registers come from it.
     */
    private int replayRecord = -1;

    /**
     * Calls the code hooks for the steps recorded, each as the instruction saw the registers, see
     * {@link #recorded(int)}, and the read / write hooks for the accesses of the watch records, see
     * {@link #replayWatch(int)}. A hook added meanwhile is called for the steps after, when it is a
     * {@link ReplayableCodeHook}; otherwise for the steps after these.
     */
    @Override
    public void onSteps(int count) {
        try {
            for (int i = 0, record = 0; i < count; i++, record += STEP_RECORD_SIZE) {
                long kind = stepRing.getLong(record + STEP_RECORD_KIND * 8);
                if (kind == RECORD_WATCH) {
                    // The post record is missing when the instruction left the guest before its step exception
                    boolean post = i + 1 < count && stepRing.getLong(record + STEP_RECORD_SIZE + STEP_RECORD_KIND * 8) == RECORD_POST;
                    replayRecord = record;
                    replayWatch(post ? record + STEP_RECORD_SIZE : -1);
                    if (post) {
                        i++;
                        record += STEP_RECORD_SIZE;
                    }
                    continue;
                }
                long pc = stepRing.getLong(record + STEP_RECORD_PC * 8);
                if (kind != RECORD_STEP) {
                    throw new IllegalStateException("Step ring record " + i + " of " + count + " has kind " + kind + ": pc=0x" + Long.toHexString(pc));
                }
                if (pc == until - 4) { // as onSoftwareStep has it
                    continue;
                }
                replayRecord = record;
                int size = codeSize(pc);
                if (i == count - 1 && isArmedBreakPoint(pc)) { // the step of a soft breakpoint, whose trap comes next
                    deferredAdded = hookSequence;
                    replayStep(pc, size, debugSequence);
                    deferredStep = pc;
                    deferredSize = size;
                } else {
                    replayStep(pc, size, Long.MAX_VALUE);
                }
            }
        } finally {
            replayRecord = -1;
        }
    }

    /**
     * Calls the code hooks numbered below the given one for the step being replayed: see {@link HookedCode#sequence}.
     */
    private void replayStep(long pc, int size, long below) {
        for (HookedCode hooked : codeHooks) {
            if (size > 0 && hooked.sequence < below && hooked.replayable && !hooked.removed && covers(hooked.begin, hooked.end, pc)) {
                hooked.callback.hook(this, pc, size, hooked.user);
            }
        }
    }

    /**
     * The pc of the step the guest recorded at a soft breakpoint, -1 for none, which the code hooks before the debugger
     * saw as the steps were replayed: those after it see it after the breakpoint's callback, as unicorn2 calls them in
     * the order they were added, see {@link #onBreakPointTrap(long, int, boolean)}. deferredAdded: the hooks numbered
     * from it on were added after the steps before it.
     */
    private long deferredStep = -1;
    private int deferredSize;
    private long deferredAdded;

    /**
     * The trap of a breakpoint instruction at pc: of a soft breakpoint, whose callback runs here, and its instruction runs
     * by a step, after which it goes back; or one of the guest's own. skipped: an IT block skips the instruction, which a
     * breakpoint does not hit. A callback that throws puts the breakpoint back at once, its instruction not run.
     * <p>
     * The step the guest recorded at the breakpoint, if any, goes on here: the code hooks after the debugger see it after
     * the callback, as {@link #hookStep(long, int, boolean)} calls them, with the registers as they are, which nothing
     * ran between, but for what the callback wrote.
     */
    protected final void onBreakPointTrap(long pc, int bkpt, boolean skipped) {
        boolean lifted = liftBreakPoint(pc);
        boolean done = false;
        try {
            long debuggerAdded = hookSequence;
            if (!lifted || !skipped) {
                interruptHookNotifier.notifyCallSVC(this, ARMEmulator.EXCP_BKPT, bkpt);
            }
            if (deferredStep >= 0) {
                long recorded = deferredStep;
                deferredStep = -1;
                if (recorded != pc) {
                    throw new IllegalStateException("The step recorded at the soft breakpoint at pc=0x" + Long.toHexString(recorded) +
                            " left for the trap at pc=0x" + Long.toHexString(pc));
                }
                for (HookedCode hooked : codeHooks) {
                    if (deferredSize > 0 && hooked.sequence > debugSequence &&
                            (hooked.replayable && hooked.sequence < deferredAdded || hooked.sequence >= debuggerAdded) &&
                            !hooked.removed && covers(hooked.begin, hooked.end, pc)) {
                        hooked.callback.hook(this, pc, deferredSize, hooked.user);
                    }
                }
            }
            done = true;
        } finally {
            if (lifted && done) {
                rearmAfterStep();
            } else if (lifted) { // a callback threw, and the instruction does not run: the breakpoint goes back
                rearmBreakPoint();
            }
        }
    }

    /**
     * Calls the read / write hooks for the accesses of the instruction of the watch record being replayed, with the
     * registers before it, and those after it of the post record at the offset after in {@link #stepRing}, -1 when
     * missing: see {@link #recordedIn(int, int)}.
     */
    protected abstract void replayWatch(int after);

    protected final boolean replaying() {
        return replayRecord >= 0;
    }

    /**
     * A register of the step being replayed, by its index in a record: x0-x30, sp_el0, pc, spsr_el1, see vectors.S.
     */
    protected final long recorded(int index) {
        return stepRing.getLong(replayRecord + index * 8);
    }

    /**
     * A register of the record at the offset in {@link #stepRing}, by its index, as {@link #recorded(int)}.
     */
    protected final long recordedIn(int record, int index) {
        return stepRing.getLong(record + index * 8);
    }

    protected final String replayedPc() {
        return "pc=0x" + Long.toHexString(recorded(STEP_RECORD_PC));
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

    @Override
    public void hook_add_new(BlockHook callback, long begin, long end, Object user_data) throws BackendException {
        throw new UnsupportedOperationException();
    }

    @Override
    public void context_restore(long context) { kvm.context_restore(context); }

    @Override
    public void context_free(long context) {
        Kvm.free(context);
    }

    @Override
    public void context_save(long context) {kvm.context_save(context);}

    @Override
    public long context_alloc() {
        return kvm.context_alloc();
    }

    @Override
    public long getMemAllocatedSize() {
        return kvm.getMemAllocatedSize();
    }

    @Override
    public long getMemResidentSize() {
        return kvm.getMemResidentSize();
    }

}
