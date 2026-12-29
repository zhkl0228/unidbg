package com.github.unidbg.arm.backend;

import com.alibaba.fastjson.util.IOUtils;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.backend.hypervisor.Hypervisor;
import com.github.unidbg.arm.backend.hypervisor.HypervisorCallback;
import com.github.unidbg.arm.backend.hypervisor.HypervisorException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

public abstract class HypervisorBackend extends FastBackend implements Backend, HypervisorCallback {

    private static final Logger log = LoggerFactory.getLogger(HypervisorBackend.class);

    protected final Hypervisor hypervisor;
    /**
     * The pages of the guest. Those of Hypervisor.framework, 16 KB on a Mac, only give them their memory.
     */
    protected final Stage1PageTables tables;
    private KernelPages kernelPages = KernelPages.NONE;
    private final List<LateFile> files = new ArrayList<>();

    protected HypervisorBackend(Emulator<?> emulator, Hypervisor hypervisor) throws BackendException {
        super(emulator);
        this.hypervisor = hypervisor;
        try {
            this.hypervisor.setHypervisorCallback(this);
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
        // From the first mem_map on, which comes before onInitialize
        this.tables = new Stage1PageTables(new Stage1PageTables.HostMemory() {
            @Override
            public void map(long address, long size, long hostAddress) {
                hypervisor.mem_map(address, size, hostAddress);
            }
            @Override
            public void mapLate(long address, long size) {
                hypervisor.mem_map_late(address, size, files.size());
            }
            @Override
            public void unmap(long address, long size) {
                hypervisor.mem_unmap(address, size);
            }
            @Override
            public void setPhysicalAddress(long address, long size, long physicalAddress) {
                hypervisor.set_physical_address(address, size, physicalAddress);
            }
            @Override
            public void write(long address, byte[] bytes) {
                hypervisor.host_write(address, bytes);
            }
            @Override
            public void invalidateTlb() {
                hypervisor.invalidate_tlb();
            }
        }, HypervisorFactory.getPageSize(), Hypervisor.STAGE1_TABLES);
    }

    /**
     * Memory only EL1 reaches, by whole pages of the host.
     */
    protected final void mapEl1(long address, long size, boolean code) {
        hypervisor.mem_map(address, size, 0);
        tables.mapEl1(address, size, code);
    }

    /**
     * The vector page: the vectors, the code that invalidates the TLB, and the native step ring handler from 0x800 on.
     */
    @Override
    public void onInitialize() {
        super.onInitialize();

        int size = HypervisorFactory.getPageSize();
        mapEl1(Hypervisor.REG_VBAR_EL1, size, true);
        ByteBuffer buffer = ByteBuffer.allocate(size);
        buffer.order(ByteOrder.LITTLE_ENDIAN);
        while (buffer.hasRemaining()) {
            if (buffer.position() == 0x400) {
                // Not hvc #0: that is an SMCCC call, and the host answers some function ids in w0 itself instead of
                // exiting, so an svc or a step taken with such a value in x0 never reached unidbg and came back with
                // x0 = 0xffffffff (seen on macOS 27.2 with w0 = 0xc11cc271). SMCCC calls use immediate 0 only.
                buffer.putInt(0xd4000022); // hvc #1
                buffer.putInt(0xd69f03e0); // eret
                continue;
            }
            if (buffer.position() == Hypervisor.TLB_INVALIDATION) {
                buffer.putInt(0xd5033a9f); // dsb ishst
                buffer.putInt(0xd508831f); // tlbi vmalle1is
                buffer.putInt(0xd5033b9f); // dsb ish
                buffer.putInt(0xd5033fdf); // isb
                buffer.putInt(0xd69f03e0); // eret
                continue;
            }
            buffer.putInt(0xd4201100); // brk #0x88
        }
        hypervisor.host_write(Hypervisor.REG_VBAR_EL1, buffer.array());
        hypervisor.invalidate_code(Hypervisor.REG_VBAR_EL1, size);
    }

    @Override
    public byte[] reg_read_vector(int regId) throws BackendException {
        try {
            if (regId >= Arm64Const.UC_ARM64_REG_Q0 && regId <= Arm64Const.UC_ARM64_REG_Q31) {
                return hypervisor.reg_read_vector(regId - Arm64Const.UC_ARM64_REG_Q0);
            } else {
                throw new UnsupportedOperationException("regId=" + regId);
            }
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void reg_write_vector(int regId, byte[] vector) throws BackendException {
        try {
            if (vector.length != 16) {
                throw new IllegalStateException("Invalid vector size");
            }

            if (regId >= Arm64Const.UC_ARM64_REG_Q0 && regId <= Arm64Const.UC_ARM64_REG_Q31) {
                hypervisor.reg_set_vector(regId - Arm64Const.UC_ARM64_REG_Q0, vector);
            } else {
                throw new UnsupportedOperationException("regId=" + regId);
            }
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public byte[] mem_read(long address, long size) throws BackendException {
        if (KernelPages.contain(address)) {
            return kernelPages.read(address, size);
        }
        if (size < 0 || size > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("invalid size: " + size);
        }
        try {
            return hypervisor.mem_read(address, (int) size);
        } catch (HypervisorException e) {
            throw new MemoryAccessException("mem_read", address, size, e);
        }
    }

    @Override
    public long mem_read_value(long address, int size) throws BackendException {
        if (size != 1 && size != 2 && size != 4 && size != 8) {
            throw new IllegalArgumentException("Invalid scalar size: " + size);
        }
        if (KernelPages.contain(address)) {
            return super.mem_read_value(address, size);
        }
        try {
            return hypervisor.mem_read_value(address, size);
        } catch (HypervisorException e) {
            throw new MemoryAccessException("mem_read", address, size, e);
        }
    }

    @Override
    protected void writeMemory(long address, byte[] bytes) throws BackendException {
        if (KernelPages.contain(address)) {
            kernelPages.write(address, bytes);
            return;
        }
        try {
            hypervisor.mem_write(address, bytes);
        } catch (HypervisorException e) {
            throw new MemoryAccessException("mem_write", address, bytes.length, e);
        }
    }

    @Override
    protected void invalidateCode(long address, int size) {
        hypervisor.invalidate_code(address, size);
    }

    @Override
    public void mem_map(long address, long size, int perms) throws BackendException {
        if (KernelPages.contain(address)) {
            if (kernelPages != KernelPages.NONE) {
                throw new BackendException("Pages of the kernel mapped already: address=0x" + Long.toHexString(address));
            }
            kernelPages = new KernelPages(address, size);
            hypervisor.set_kernel_pages(address, kernelPages.getMemory());
            return;
        }
        try {
            tables.map(address, size, perms);
            hypervisor.set_page_perms(address, size, perms);
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    /**
     * The guest never gets the pages of the file themselves: macOS panics when one of them is of a file whose code the host runs, such
     * as the dyld shared cache of its own system (VIOLATION_ILLEGAL_MAPPING_TYPE of the SPTM, macOS 27.2).
     */
    @Override
    public void mem_map_file(long address, long size, int perms, File file, long offset, FileChanges changes) throws BackendException {
        LateFile late = new LateFile(file, offset, address, size, changes);
        files.add(late);
        try {
            long[] hostPages = tables.mapLate(address, size, perms);
            hypervisor.set_page_perms(address, size, perms);
            long end = address + size;
            if (address < hostPages[0]) {
                mem_write(address, late.read(address, Math.min(hostPages[0], end)));
            }
            if (hostPages[1] < end) {
                mem_write(hostPages[1], late.read(hostPages[1], end));
            }
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void onFirstUse(int file, long address) {
        LateFile late = files.get(file - 1);
        long begin = address & -LateFile.BLOCK_SIZE;
        hypervisor.mem_fill(begin, late.read(begin, begin + LateFile.BLOCK_SIZE), file);
    }

    @Override
    protected void mapHostMemory(long address, long size, int perms, long hostAddress, boolean shared) {
        try {
            tables.map(address, size, perms, hostAddress, shared);
            hypervisor.set_page_perms(address, size, perms);
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void mem_protect(long address, long size, int perms) throws BackendException {
        try {
            tables.protect(address, size, perms);
            hypervisor.set_page_perms(address, size, perms);
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void mem_unmap(long address, long size) throws BackendException {
        try {
            tables.unmap(address, size);
            hypervisor.set_page_perms(address, size, Hypervisor.NOT_MAPPED);
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    protected class EventMemHookNotifier {
        private final EventMemHook callback;
        private final int type;
        private final Object user;

        public EventMemHookNotifier(EventMemHook callback, int type, Object user) {
            this.callback = callback;
            this.type = type;
            this.user = user;
        }
        public void notify(EventMemHook.UnmappedType unmappedType, long address, int size, long value) {
            int hookType;
            switch (unmappedType) {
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
            if ((type & hookType) != 0) {
                callback.hook(HypervisorBackend.this, address, size, value, user, unmappedType);
            }
        }
    }

    protected EventMemHookNotifier eventMemHookNotifier;

    @Override
    public void hook_add_new(EventMemHook callback, int type, Object userData) throws BackendException {
        if (eventMemHookNotifier != null) {
            throw new IllegalStateException();
        }
        eventMemHookNotifier = new EventMemHookNotifier(callback, type, userData);
    }

    protected InterruptHookNotifier interruptHookNotifier;

    @Override
    public void hook_add_new(InterruptHook callback, Object userData) throws BackendException {
        if (interruptHookNotifier != null) {
            throw new IllegalStateException();
        } else {
            interruptHookNotifier = new InterruptHookNotifier(callback, userData);
        }
    }

    protected final void notifyInterruptHook(int intno, int swi) {
        if (log.isDebugEnabled()) {
            log.debug("notifyInterruptHook intno={}, swi={}", intno, swi);
        }
        if (interruptHookNotifier == null) {
            throw new IllegalStateException("interruptHookNotifier is null, bindInterruptHook not called before exception intno=" + intno + ", swi=" + swi);
        }
        interruptHookNotifier.notifyCallSVC(this, intno, swi);
    }

    protected final void callSVC(long pc, int swi) {
        if (log.isDebugEnabled()) {
            log.debug("callSVC pc=0x{}, until=0x{}, swi={}", Long.toHexString(pc), Long.toHexString(until), swi);
        }
        if (pc == until) {
            emu_stop();
            return;
        }
        notifyInterruptHook(ARMEmulator.EXCP_SWI, swi);
    }

    @Override
    public void hook_add_new(BlockHook callback, long begin, long end, Object userData) throws BackendException {
        throw new UnsupportedOperationException();
    }

    protected static final int INS_SIZE = 4;

    protected long until;

    protected void onRunStart() {
    }

    @Override
    public final synchronized void emu_start(long begin, long until, long timeout, long count) throws BackendException {
        if (log.isDebugEnabled()) {
            log.debug("emu_start begin=0x{}, until=0x{}, timeout={}, count={}", Long.toHexString(begin), Long.toHexString(until), timeout, count);
        }
        this.until = until + INS_SIZE;
        onRunStart();
        try {
            interrupted = hypervisor.emu_start(begin);
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    private boolean interrupted;

    @Override
    public void emu_interrupt() {
        hypervisor.emu_interrupt();
    }

    @Override
    public boolean isInterrupted() {
        return interrupted;
    }

    @Override
    public void emu_stop() throws BackendException {
        try {
            hypervisor.emu_stop();
        } catch (HypervisorException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void destroy() throws BackendException {
        IOUtils.close(hypervisor);
        files.forEach(IOUtils::close);
        super.destroy();
    }

    @Override
    public long getMemAllocatedSize() {
        return hypervisor.getMemAllocatedSize();
    }

    @Override
    public long getMemResidentSize() {
        return hypervisor.getMemResidentSize();
    }

    @Override
    public boolean isHypervisor() {
        return true;
    }
}
