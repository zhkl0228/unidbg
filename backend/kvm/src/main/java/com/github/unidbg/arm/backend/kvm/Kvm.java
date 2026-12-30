package com.github.unidbg.arm.backend.kvm;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.Closeable;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public class Kvm implements Closeable {

    private static final Logger log = LoggerFactory.getLogger(Kvm.class);

    private static native int setKvmCallback(long handle, KvmCallback callback);

    /**
     * What emu_start returns when the run left for {@link #emu_interrupt()}.
     */
    public static final int INTERRUPTED = 2;

    public static native int getMaxSlots(long handle);
    public static native int getPageSize();
    private static native long nativeInitialize(boolean is64Bit);
    private static native void nativeDestroy(long handle);

    private static native long set_user_memory_region(long handle, int slot, long guest_phys_addr, long memory_size, long userspace_addr);
    private static native boolean remove_user_memory_region(long handle, int slot, long guest_phys_addr);
    private static native boolean map_pages(long handle, long address, long size, long hostAddress);
    private static native boolean unmap_pages(long handle, long address, long size, boolean drop);

    private static native long reg_read_cpacr_el1(long handle);
    private static native int reg_set_cpacr_el1(long handle, long value);

    private static native int reg_set_fpexc(long handle, long value);
    private static native int reg_set_sp64(long handle, long value);
    private static native long reg_read_sp64(long handle);
    private static native int reg_set_tpidr_el0(long handle, long value);
    private static native long reg_read_tpidr_el0(long handle);
    private static native int reg_set_tpidrro_el0(long handle, long value);
    private static native long reg_read_tpidrro_el0(long handle);
    private static native void reg_set_fp_status(long handle, boolean control, long value);
    private static native long reg_read_fp_status(long handle, boolean control);
    private static native int reg_set_nzcv(long handle, long value);
    private static native long reg_read_pc64(long handle);
    private static native void reg_set_pc64(long handle, long value);
    private static native long reg_read_nzcv(long handle);
    private static native void set_kernel_pages(long handle, long address, ByteBuffer memory);
    private static native void invalidate_tlb(long handle);
    private static native void install_vectors(long handle);
    private static native ByteBuffer memory_buffer(long handle, long address, int size);
    private static native void set_stepping(long handle, boolean on);
    private static native void set_watching(long handle, boolean on);
    private static native int getWRPs(long handle);
    private static native void set_watchpoint(long handle, int n, long dbgwvr, long dbgwcr);
    private static native void step_over(long handle);
    public static native int getZeroBlockSize();
    private static native void set_spsr_ss(long handle, boolean on);
    private static native void invalidate_code(long handle, long address, int size);

    private static native void set_physical_address(long handle, long address, long size, long physicalAddress);
    private static native void host_write(long handle, long address, byte[] bytes);
    private static native int mem_write(long handle, long address, byte[] bytes);
    private static native byte[] mem_read(long handle, long address, int size);

    private static native int reg_write(long handle, int index, long value);
    private static native long reg_read(long handle, int index);
    private static native byte[] reg_read_vector(long handle, int index);
    private static native void reg_write_vector(long handle, int index, byte[] vector);
    private static native boolean run_vector(long handle, int insn);
    private static native void run_load_store(long handle, int insn, long address);

    private static native int emu_start(long handle, long pc);
    private static native int emu_stop(long handle);
    private static native void emu_interrupt(long handle);

    public static native void free(long context);
    private static native long context_alloc(long handle);
    private static native void context_save(long handle, long context);
    private static native void context_restore(long handle, long context);
    private static native long suspend_run(long handle);
    private static native void resume_run(long handle, long run);

    private static native long mem_allocated_size(long handle);
    private static native long mem_resident_size(long handle);

    private final long nativeHandle;


    public Kvm(boolean is64Bit) {
        this.nativeHandle = nativeInitialize(is64Bit);
    }

    public void setKvmCallback(KvmCallback callback) {
        if (log.isDebugEnabled()) {
            log.debug("setKvmCallback callback{}", callback);
        }

        int ret = setKvmCallback(nativeHandle, callback);
        if (ret != 0) {
            throw new KvmException("ret=" + ret);
        }
    }

    /**
     * Gives the guest memory, of which no page is mapped yet.
     *
     * @param hostAddress where it is, or 0 for new memory, which is zero
     * @return where it is
     */
    public long set_user_memory_region(int slot, long address, long size, long hostAddress) {
        return set_user_memory_region(nativeHandle, slot, address, size, hostAddress);
    }

    public void remove_user_memory_region(int slot, long address) {
        if (!remove_user_memory_region(nativeHandle, slot, address)) {
            throw new KvmException("remove_user_memory_region failed: slot=" + slot + ", address=0x" + Long.toHexString(address));
        }
    }

    public void map_pages(long address, long size, long hostAddress) {
        if (!map_pages(nativeHandle, address, size, hostAddress)) {
            throw new KvmException("A page is mapped or past the page table: address=0x" + Long.toHexString(address) + ", size=0x" + Long.toHexString(size));
        }
    }

    /**
     * @param drop whether the host takes back what the pages have, which are zero when they are mapped again
     */
    public void unmap_pages(long address, long size, boolean drop) {
        if (!unmap_pages(nativeHandle, address, size, drop)) {
            throw new KvmException("A page is not mapped, or the host keeps it: address=0x" + Long.toHexString(address) + ", size=0x" + Long.toHexString(size));
        }
    }

    public long reg_read_cpacr_el1() {
        long cpacr = reg_read_cpacr_el1(nativeHandle);
        if (log.isDebugEnabled()) {
            log.debug("reg_read_cpacr_el1=0x{}", Long.toHexString(cpacr));
        }
        return cpacr;
    }

    public void reg_set_cpacr_el1(long value) {
        if (log.isDebugEnabled()) {
            log.debug("reg_set_cpacr_el1 value=0x{}", Long.toHexString(value));
        }
        int ret = reg_set_cpacr_el1(nativeHandle, value);
        if (ret != 0) {
            throw new KvmException("ret=" + ret);
        }
    }

    public void reg_set_sp64(long value) {
        if (log.isDebugEnabled()) {
            log.debug("reg_set_sp64 value=0x{}", Long.toHexString(value));
        }
        int ret = reg_set_sp64(nativeHandle, value);
        if (ret != 0) {
            throw new KvmException("ret=" + ret);
        }
    }

    public void reg_set_fpexc(long value) {
        if (log.isDebugEnabled()) {
            log.debug("reg_set_fpexc value=0x{}", Long.toHexString(value));
        }
        int ret = reg_set_fpexc(nativeHandle, value);
        if (ret != 0) {
            throw new KvmException("ret=" + ret);
        }
    }

    /**
     * Pages in the kernel's half of the addresses, which the guest cannot map: the native code answers its loads there.
     *
     * @param memory a direct buffer, which has to stay
     */
    public void set_kernel_pages(long address, ByteBuffer memory) {
        set_kernel_pages(nativeHandle, address, memory);
    }

    /**
     * The stage 1 tables changed what they mapped: the guest invalidates its TLB before it runs again.
     */
    public void invalidate_tlb() {
        invalidate_tlb(nativeHandle);
    }

    /**
     * Copies EL1's code, vectors.S, to the page of the vector table, which a memory region maps.
     */
    public void install_vectors() {
        install_vectors(nativeHandle);
    }

    /**
     * The memory of the guest at address, page aligned, which one memory region maps whole.
     */
    public ByteBuffer memory_buffer(long address, int size) {
        return memory_buffer(nativeHandle, address, size).order(ByteOrder.LITTLE_ENDIAN);
    }

    /**
     * Turns the software step on or off: MDSCR_EL1.SS.
     */
    public void set_stepping(boolean on) {
        set_stepping(nativeHandle, on);
    }

    /**
     * MDSCR_EL1.MDE: the watchpoints set by {@link #set_watchpoint(int, long, long)} on.
     */
    public void set_watching(boolean on) {
        set_watching(nativeHandle, on);
    }

    /**
     * The watchpoints the guest has.
     */
    public int getWRPs() {
        return getWRPs(nativeHandle);
    }

    /**
     * DBGWVR and DBGWCR of watchpoint n: a DBGWCR of 0 turns it off. EL1 loads them before EL0 goes on, see vectors.S.
     */
    public void set_watchpoint(int n, long dbgwvr, long dbgwcr) {
        set_watchpoint(nativeHandle, n, dbgwvr, dbgwcr);
    }

    /**
     * The instruction a watchpoint stopped, whose accesses have been reported, runs with the watchpoints off, which the
     * step exception after it turns back on: see vectors.S.
     */
    public void step_over() {
        step_over(nativeHandle);
    }

    /**
     * With the software step on, whether EL0 runs the instruction it returns to before the step exception, else the step
     * exception comes first: SPSR_EL1.SS.
     */
    public void set_spsr_ss(boolean on) {
        set_spsr_ss(nativeHandle, on);
    }

    /**
     * The code at address changed: the instruction cache drops what it held of it, for the guest to fetch it anew.
     */
    public void invalidate_code(long address, int size) {
        invalidate_code(nativeHandle, address, size);
    }

    public long reg_read_sp64() {
        long sp = reg_read_sp64(nativeHandle);
        if (log.isDebugEnabled()) {
            log.debug("reg_read_sp64=0x{}", Long.toHexString(sp));
        }
        return sp;
    }

    public long reg_read_pc64() {
        long pc = reg_read_pc64(nativeHandle);
        if (log.isDebugEnabled()) {
            log.debug("reg_read_pc64=0x{}", Long.toHexString(pc));
        }
        return pc;
    }

    /**
     * Where EL0 goes on from the trap it is in: ELR_EL1, as reg_read_pc64 reads it.
     */
    public void reg_set_pc64(long value) {
        reg_set_pc64(nativeHandle, value);
    }

    /**
     * @param control FPCR, otherwise FPSR
     */
    public void reg_set_fp_status(boolean control, long value) {
        reg_set_fp_status(nativeHandle, control, value);
    }

    public long reg_read_fp_status(boolean control) {
        return reg_read_fp_status(nativeHandle, control);
    }

    public long reg_read_nzcv() {
        long nzcv = reg_read_nzcv(nativeHandle);
        if (log.isDebugEnabled()) {
            log.debug("reg_read_nzcv=0x{}", Long.toHexString(nzcv));
        }
        return nzcv;
    }

    public long reg_read_tpidr_el0() {
        long value = reg_read_tpidr_el0(nativeHandle);
        if (log.isDebugEnabled()) {
            log.debug("reg_read_tpidr_el0=0x{}", Long.toHexString(value));
        }
        return value;
    }

    public long reg_read_tpidrro_el0() {
        long value = reg_read_tpidrro_el0(nativeHandle);
        if (log.isDebugEnabled()) {
            log.debug("reg_read_tpidrro_el0=0x{}", Long.toHexString(value));
        }
        return value;
    }

    public int getMaxSlots(){
        int ret = getMaxSlots(nativeHandle);
        if (ret <= 0)
            throw new KvmException("getMaxSlots failed: ret=" + ret);
        return ret;
    }

    /**
     * Tells the native code that the stage 1 tables map pages of the guest to the physical addresses from this one on, or to
     * themselves again.
     */
    public void set_physical_address(long address, long size, long physicalAddress) {
        set_physical_address(nativeHandle, address, size, physicalAddress);
    }

    /**
     * Writes to a page of a memory region, whatever the pages of the guest.
     */
    public void host_write(long address, byte[] bytes) {
        host_write(nativeHandle, address, bytes);
    }

    public void mem_write(long address, byte[] bytes) {
        long start = log.isDebugEnabled() ? System.currentTimeMillis() : 0;
        int ret = mem_write(nativeHandle, address, bytes);
        if (log.isDebugEnabled()) {
            log.debug("mem_write address=0x{}, size={}, offset={}ms", Long.toHexString(address), bytes.length, System.currentTimeMillis() - start);
        }
        if (ret != 0) {
            throw new KvmException("ret=" + ret);
        }
    }

    public byte[] mem_read(long address, int size) {
        long start = log.isDebugEnabled() ? System.currentTimeMillis() : 0;
        byte[] ret = mem_read(nativeHandle, address, size);
        if (log.isDebugEnabled()) {
            log.debug("mem_read address=0x{}, size={}, offset={}ms", Long.toHexString(address), size, System.currentTimeMillis() - start);
        }
        if (ret == null) {
            throw new KvmException();
        }
        return ret;
    }

    public void reg_set_tpidr_el0(long value) {
        if (log.isDebugEnabled()) {
            log.debug("reg_set_tpidr_el0 value=0x{}", Long.toHexString(value));
        }
        int ret = reg_set_tpidr_el0(nativeHandle, value);
        if (ret != 0) {
            throw new KvmException("ret=" + ret);
        }
    }

    public void reg_set_tpidrro_el0(long value) {
        if (log.isDebugEnabled()) {
            log.debug("reg_set_tpidrro_el0 value=0x{}", Long.toHexString(value));
        }
        int ret = reg_set_tpidrro_el0(nativeHandle, value);
        if (ret != 0) {
            throw new KvmException("ret=" + ret);
        }
    }

    public void reg_set_nzcv(long value) {
        if (log.isDebugEnabled()) {
            log.debug("reg_set_nzcv value=0x{}", Long.toHexString(value));
        }
        int ret = reg_set_nzcv(nativeHandle, value);
        if (ret != 0) {
            throw new KvmException("ret=" + ret);
        }
    }

    public void reg_write64(int index, long value) {
        if (index < 0 || index > 30) {
            throw new IllegalArgumentException("index=" + index);
        }
        if (log.isDebugEnabled()) {
            log.debug("reg_write64 index={}, value=0x{}", index, Long.toHexString(value));
        }
        int ret = reg_write(nativeHandle, index, value);
        if (ret != 0) {
            throw new KvmException("ret=" + ret);
        }
    }

    public long reg_read64(int index) {
        if (index < 0 || index > 30) {
            throw new IllegalArgumentException("index=" + index);
        }
        if (log.isDebugEnabled()) {
            log.debug("reg_read64 index={}", index);
        }
        return reg_read(nativeHandle, index);
    }

    /**
     * V0 to V31, little-endian: an AArch32 guest has D(2n) and D(2n+1) in the low and high halves of Vn.
     */
    public byte[] reg_read_vector(int index) {
        return reg_read_vector(nativeHandle, index);
    }

    public void reg_write_vector(int index, byte[] vector) {
        reg_write_vector(nativeHandle, index, vector);
    }

    /**
     * Does what an instruction of the vector registers does that ARMv8.0 leaves to the CPU: AES, SHA1, SHA256 and PMULL, and those of
     * ARMv8.1 to 8.3, the arithmetic of half precision, SQRDMLAH and SQRDMLSH, FCMLA, FCADD and FJCVTZS. False for any other.
     */
    final boolean run_vector(int insn) {
        return run_vector(nativeHandle, insn);
    }

    /**
     * Does what an instruction of {@link A64LoadStore#isOptional()} does, at an address EL0 may access, in place of the one the
     * guest has left for.
     */
    final void run_load_store(int insn, long address) {
        run_load_store(nativeHandle, insn, address);
    }

    /**
     * @return whether the run left for {@link #emu_interrupt()}, and is to go on at the pc
     */
    public boolean emu_start(long begin) {
        int ret = emu_start(nativeHandle, begin);
        if (ret == INTERRUPTED) {
            return true;
        }
        if (ret != 0) {
            throw new KvmException("ret=" + ret);
        }
        return false;
    }

    /**
     * Has the run leave between two instructions, the code hooks of the next one not called yet: called by another thread
     * while it runs.
     */
    public void emu_interrupt() {
        emu_interrupt(nativeHandle);
    }

    public void emu_stop() {
        if (log.isDebugEnabled()) {
            log.debug("emu_stop");
        }

        int ret = emu_stop(nativeHandle);
        if (ret != 0) {
            throw new KvmException("ret=" + ret);
        }
    }

    public long getMemAllocatedSize() {
        return mem_allocated_size(nativeHandle);
    }

    public long getMemResidentSize() {
        return mem_resident_size(nativeHandle);
    }

    @Override
    public void close() {
        nativeDestroy(nativeHandle);
    }
    public long context_alloc() {
        return context_alloc(nativeHandle);
    }

    public void context_save(long context) {
        context_save(nativeHandle, context);
    }

    public void context_restore(long context) {
        context_restore(nativeHandle, context);
    }

    /**
     * Keeps the registers of the run whose callback is being called, and what was asked of it, for others to run meanwhile.
     *
     * @return for {@link #resume_run(long)}, which has to be called once
     */
    public long suspend_run() {
        return suspend_run(nativeHandle);
    }

    public void resume_run(long run) {
        resume_run(nativeHandle, run);
    }
}
