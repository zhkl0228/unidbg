package com.github.unidbg.arm.backend;

import com.alibaba.fastjson.util.IOUtils;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.backend.kvm.Kvm;
import com.github.unidbg.arm.backend.kvm.KvmCallback;
import com.github.unidbg.arm.backend.kvm.KvmException;
import com.github.unidbg.arm.backend.kvm.Stage1PageTables;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.UnicornConst;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

public abstract class KvmBackend extends FastBackend implements Backend, KvmCallback {

    private static final Logger log = LoggerFactory.getLogger(KvmBackend.class);

    protected static final long REG_VBAR_EL1 = 0xf0000000L;
    private static final long STAGE1_TABLES = REG_VBAR_EL1 + 0x10000;
    private static final long MMIO_TRAP_ADDRESS = 0x76543210L;
    private static final int TLBI_STUB_OFFSET = 0x800; // past the vector table, see invalidate_tlb

    private static final int FSC_TRANSLATION = 0x04;
    private static final int FSC_PERMISSION = 0x0c;
    protected static final int FSC_ALIGNMENT = 0x21;

    protected final Kvm kvm;
    private final int pageSize;

    private int slotIndex;
    private final UserMemoryRegion[] slots;
    protected final Map<Long, UserMemoryRegion> memoryRegionMap; // key is guest_phys_addr
    protected final Stage1PageTables tables;

    protected KvmBackend(Emulator<?> emulator, Kvm kvm) throws BackendException {
        super(emulator);
        this.kvm = kvm;
        this.pageSize = Kvm.getPageSize();

        int maxSlots = kvm.getMaxSlots();
        if (log.isDebugEnabled()) {
            log.debug("init kvm backend kvm={}, maxSlots=0x{}, pageSize=0x{}", kvm, Integer.toHexString(maxSlots), Integer.toHexString(pageSize));
        }

        this.slots = new UserMemoryRegion[maxSlots];
        this.memoryRegionMap = new TreeMap<>();
        try {
            this.kvm.setKvmCallback(this);
        } catch (KvmException e) {
            throw new BackendException(e);
        }

        // The stage 1 tables of the vCPU, see create_kvm_cpu: 64 KB past the vector table, beyond its page whatever the
        // page size of the host, and from the first mem_map on, which comes before onInitialize
        this.tables = new Stage1PageTables(new Stage1PageTables.TableMemory() {
            @Override
            public void map(long address, long size) {
                mapRegion(address, size);
            }
            @Override
            public void write(long address, byte[] bytes) {
                kvm.mem_write(address, bytes);
            }
            @Override
            public void invalidateTlb() {
                kvm.invalidate_tlb();
            }
        }, STAGE1_TABLES);
        // The page the trap's store goes to, which no region maps
        this.tables.mapEl1(MMIO_TRAP_ADDRESS & ~(Stage1PageTables.GRANULE - 1L), Stage1PageTables.GRANULE, false);
    }

    /**
     * The vector table, which only EL1 reaches: each entry makes the trap's store, from w0 for the synchronous exceptions
     * of EL0 and from w1 for the others, then returns. The stub past it invalidates the TLB, then returns as well.
     */
    @Override
    public void onInitialize() {
        super.onInitialize();

        mapRegion(REG_VBAR_EL1, pageSize);
        tables.mapEl1(REG_VBAR_EL1, pageSize, true);
        ByteBuffer buffer = ByteBuffer.allocate(pageSize).order(ByteOrder.LITTLE_ENDIAN);
        while (buffer.position() < TLBI_STUB_OFFSET) {
            buffer.putInt(buffer.position() == getSynchronousVector() ? 0x390003e0 : 0x390003e1); // strb w0|w1, [sp]
            buffer.putInt(0xd69f03e0); // eret
        }
        buffer.putInt(0xd508831f); // tlbi vmalle1is
        buffer.putInt(0xd5033b9f); // dsb ish
        buffer.putInt(0xd5033fdf); // isb
        buffer.putInt(0xd69f03e0); // eret
        kvm.mem_write(REG_VBAR_EL1, buffer.array());
    }

    /**
     * The offset in the vector table of the synchronous exceptions of EL0.
     */
    protected abstract int getSynchronousVector();

    private int allocateSlot() {
        for (int i = slotIndex; i < slots.length; i++) {
            if (slots[i] == null) {
                return i;
            }
        }
        throw new BackendException("Allocate slot failed: slotIndex=" + slotIndex + ", maxSlots=" + slots.length);
    }

    @Override
    public void mem_map(long address, long size, int perms) throws BackendException {
        mapRegion(address, size);
        tables.map(address, size, perms);
    }

    /**
     * The memory region alone, which stage 1 does not map.
     */
    private void mapRegion(long address, long size) {
        if ((address & (pageSize - 1)) != 0) {
            throw new IllegalArgumentException("mem_map address=0x" + Long.toHexString(address));
        }
        if ((size & (pageSize - 1)) != 0) {
            throw new IllegalArgumentException("mem_map size=0x" + Long.toHexString(size));
        }

        int slot = allocateSlot();
        long userspace_addr = kvm.set_user_memory_region(slot, address, size, 0L);
        if (log.isDebugEnabled()) {
            log.debug("mem_map slot={}, address=0x{}, size=0x{}, userspace_addr=0x{}", slot, Long.toHexString(address), Long.toHexString(size), Long.toHexString(userspace_addr));
        }
        UserMemoryRegion region = new UserMemoryRegion(slot, address, size, userspace_addr);
        memoryRegionMap.put(region.guest_phys_addr, region);
        slots[slot++] = region;
        slotIndex = slot;
    }

    private void mem_unmap_page(long address, UserMemoryRegion region) {
        if (pageSize == region.memory_size) { // page size region
            if (address != region.guest_phys_addr) {
                throw new IllegalStateException("address=0x" + Long.toHexString(address) + ", guest_phys_addr=0x" + Long.toHexString(region.guest_phys_addr));
            }

            kvm.remove_user_memory_region(region.slot, region.guest_phys_addr, region.memory_size, region.userspace_addr, 0x0);
            slotIndex = region.slot;
            slots[slotIndex] = null;
            memoryRegionMap.remove(region.guest_phys_addr);
            return;
        }
        if (address == region.guest_phys_addr && pageSize < region.memory_size) { // region first page
            kvm.remove_user_memory_region(region.slot, region.guest_phys_addr, pageSize, region.userspace_addr, 0x0);
            memoryRegionMap.remove(region.guest_phys_addr);

            long userspace_addr = kvm.set_user_memory_region(region.slot, region.guest_phys_addr + pageSize, region.memory_size - pageSize, region.userspace_addr + pageSize);
            UserMemoryRegion newRegion = new UserMemoryRegion(region.slot, region.guest_phys_addr + pageSize, region.memory_size - pageSize, userspace_addr);
            memoryRegionMap.put(newRegion.guest_phys_addr, newRegion);
            slots[newRegion.slot] = newRegion;
            return;
        }
        if (address > region.guest_phys_addr && address + pageSize == region.guest_phys_addr + region.memory_size) { // region last page
            long off = address - region.guest_phys_addr;
            kvm.remove_user_memory_region(region.slot, region.guest_phys_addr, pageSize, region.userspace_addr, off);
            memoryRegionMap.remove(region.guest_phys_addr);

            long userspace_addr = kvm.set_user_memory_region(region.slot, region.guest_phys_addr, region.memory_size - pageSize, region.userspace_addr);
            UserMemoryRegion newRegion = new UserMemoryRegion(region.slot, region.guest_phys_addr, region.memory_size - pageSize, userspace_addr);
            memoryRegionMap.put(newRegion.guest_phys_addr, newRegion);
            slots[newRegion.slot] = newRegion;
            return;
        }

        // region middle page
        if (address > region.guest_phys_addr && address + pageSize < region.guest_phys_addr + region.memory_size) { // split region
            kvm.remove_user_memory_region(region.slot, region.guest_phys_addr, 0, region.userspace_addr, 0);
            memoryRegionMap.remove(region.guest_phys_addr);

            long first_memory_size = address - region.guest_phys_addr;
            long second_memory_size = region.memory_size - first_memory_size;
            long first_guest_phys_addr = region.guest_phys_addr;

            long first_userspace_addr = kvm.set_user_memory_region(region.slot, first_guest_phys_addr, first_memory_size, region.userspace_addr);

            UserMemoryRegion first = new UserMemoryRegion(region.slot, first_guest_phys_addr, first_memory_size, first_userspace_addr);
            memoryRegionMap.put(first.guest_phys_addr, first);
            slots[first.slot] = first;

            int slot = allocateSlot();
            long second_userspace_addr = kvm.set_user_memory_region(slot, address, second_memory_size, first_userspace_addr + first_memory_size);
            UserMemoryRegion second = new UserMemoryRegion(slot, address, second_memory_size, second_userspace_addr);
            memoryRegionMap.put(second.guest_phys_addr, second);
            slots[slot++] = second;
            slotIndex = slot;

            unmapRegion(address, pageSize);
            return;
        }

        throw new UnsupportedOperationException("address=0x" + Long.toHexString(address));
    }

    @Override
    public final void mem_unmap(long address, long size) throws BackendException {
        if ((address & (pageSize - 1)) != 0) {
            throw new IllegalArgumentException("mem_unmap address=0x" + Long.toHexString(address));
        }
        if ((size & (pageSize - 1)) != 0) {
            throw new IllegalArgumentException("mem_unmap size=0x" + Long.toHexString(size));
        }

        tables.unmap(address, size);
        unmapRegion(address, size);
    }

    private void unmapRegion(long address, long size) {
        for (long i = address; i < address + size; i += pageSize) {
            UserMemoryRegion userMemoryRegion = findUserMemoryRegion(i);

            mem_unmap_page(i, userMemoryRegion);
        }
    }

    private UserMemoryRegion findUserMemoryRegion(long i) {
        UserMemoryRegion userMemoryRegion = null;
        for (UserMemoryRegion region : memoryRegionMap.values()) {
            long min = Math.max(i, region.guest_phys_addr);
            long max = Math.min(i + pageSize, region.guest_phys_addr + region.memory_size);
            if (min < max) {
                userMemoryRegion = region;
                break;
            }
        }
        if (userMemoryRegion == null) {
            throw new IllegalStateException("find userMemoryRegion failed: i=0x" + Long.toHexString(i));
        }
        return userMemoryRegion;
    }

    @Override
    public final void mem_protect(long address, long size, int perms) throws BackendException {
        tables.protect(address, size, perms);
    }

    @Override
    public final void mem_write(long address, byte[] bytes) throws BackendException {
        try {
            kvm.mem_write(address, bytes);
        } catch (KvmException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public final byte[] mem_read(long address, long size) throws BackendException {
        try {
            return hideBreakPoints(address, kvm.mem_read(address, (int) size));
        } catch (KvmException e) {
            throw new BackendException(e);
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
        try {
            kvm.emu_start(begin);
        } catch (KvmException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public final void emu_stop() throws BackendException {
        try {
            kvm.emu_stop();
        } catch (KvmException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public int getPageSize() {
        return pageSize;
    }

    @Override
    public void destroy() throws BackendException {
        IOUtils.close(kvm);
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
    protected final KvmException handleAbort(int ec, long esr, long far) {
        if (ec == EC_DATAABORT && (esr & 0x3f) == FSC_ALIGNMENT) {
            return new KvmException("Unaligned memory access: address=0x" + Long.toHexString(far) + ", pc=0x" + Long.toHexString(kvm.reg_read_pc64()));
        }
        int fsc = (int) (esr & 0x3c); // the fault status code, without the level
        boolean mapped = tables.isMapped(far); // a permission fault at a page EL1 alone reaches is one of unmapped memory
        if (fsc != FSC_TRANSLATION && fsc != FSC_PERMISSION || mapped && fsc == FSC_TRANSLATION) {
            throw new UnsupportedOperationException("handleException ec=0x" + Integer.toHexString(ec) + ", esr=0x" + Long.toHexString(esr) +
                    ", far=0x" + Long.toHexString(far) + ", mapped=" + mapped + ", pc=0x" + Long.toHexString(kvm.reg_read_pc64()));
        }
        long pc = kvm.reg_read_pc64();
        EventMemHook.UnmappedType type;
        if (ec == EC_INSNABORT) {
            type = EventMemHook.UnmappedType.Fetch;
        } else {
            type = ((esr >> 6) & 1) != 0 ? EventMemHook.UnmappedType.Write : EventMemHook.UnmappedType.Read; // ISS.WnR
        }
        if (mapped) {
            return deniedAccess(type, far, pc);
        }
        int size = 4;
        long value = 0;
        if (ec != EC_INSNABORT) {
            DataAccess access = DataAccess.of(this, emulator.is64Bit(), esr, far, pc);
            size = access.size;
            value = access.value;
        }
        notifyUnmapped(type, far, size, value);
        return invalidAccess(type, far, size, pc);
    }

    /**
     * The exception to throw for an access the permissions of its page do not allow, which unicorn reports to no hook.
     */
    protected static KvmException deniedAccess(EventMemHook.UnmappedType type, long address, long pc) {
        String where = ": address=0x" + Long.toHexString(address) + ", pc=0x" + Long.toHexString(pc);
        switch (type) {
            case Read:
                return new KvmException("Read from non-readable memory" + where);
            case Write:
                return new KvmException("Write to write-protected memory" + where);
            default:
                return new KvmException("Fetch from non-executable memory" + where);
        }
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
     * The exception to throw for an access to unmapped memory, the run stopped at the instruction.
     */
    protected static KvmException invalidAccess(EventMemHook.UnmappedType type, long address, int size, long pc) {
        return new KvmException("Invalid memory " + type.name().toLowerCase(Locale.ROOT) + ": address=0x" + Long.toHexString(address) +
                ", size=" + size + ", pc=0x" + Long.toHexString(pc));
    }

    @Override
    public void hook_add_new(ReadHook callback, long begin, long end, Object user_data) throws BackendException {
        throw new UnsupportedOperationException();
    }

    @Override
    public void hook_add_new(WriteHook callback, long begin, long end, Object user_data) throws BackendException {
        throw new UnsupportedOperationException();
    }

    @Override
    public void hook_add_new(CodeHook callback, long begin, long end, Object user_data) throws BackendException {
        throw new UnsupportedOperationException();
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
