package com.github.unidbg.arm.backend.hypervisor;

import com.github.unidbg.arm.backend.Stage1PageTables;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.Closeable;
import java.nio.ByteBuffer;

public class Hypervisor implements Closeable {

    private static final Logger log = LoggerFactory.getLogger(Hypervisor.class);

    /**
     * What only EL1 reaches: the vector page, with the code at TLB_INVALIDATION, then the step ring's control block and its
     * records, see {@link #step_ring_buffer()}, and the stage 1 tables, the level 1 table first.
     */
    public static final long REG_VBAR_EL1 = 0xf0000000L;
    public static final int TLB_INVALIDATION = 0x600;
    public static final long STEP_RING_CONTROL = REG_VBAR_EL1 + 0x4000;
    public static final int STEP_RING_CONTROL_SIZE = 0x10000;
    public static final int STEP_RING_SIZE = 0x400000;
    public static final long STAGE1_TABLES = REG_VBAR_EL1 + 0x800000;

    public static final long PSTATE$SS = 1 << 21;

    /**
     * What emu_start returns when the run left for {@link #emu_interrupt()}.
     */
    public static final int INTERRUPTED = 2;

    private static native int setHypervisorCallback(long handle, HypervisorCallback callback);

    private static native long nativeInitialize(boolean is64Bit);
    private static native void nativeDestroy(long handle);

    private static native int mem_unmap(long handle, long address, long size);
    private static native int mem_map(long handle, long address, long size, long hostAddress);
    private static native int mem_map_late(long handle, long address, long size, int file);
    private static native void mem_fill(long handle, long address, byte[] bytes, int file);
    private static native void set_page_perms(long handle, long address, long size, int perms);
    private static native void set_physical_address(long handle, long address, long size, long physicalAddress);
    private static native void host_write(long handle, long address, byte[] bytes);
    private static native void invalidate_tlb(long handle);

    private static native int reg_write(long handle, int index, long value);
    private static native int reg_set_sp64(long handle, long value);
    private static native int reg_set_tpidr_el0(long handle, long value);
    private static native long reg_read_tpidr_el0(long handle);
    private static native int reg_set_tpidrro_el0(long handle, long value);
    private static native long reg_read_tpidrro_el0(long handle);
    private static native int reg_set_nzcv(long handle, long value);
    private static native int reg_set_fp_status(long handle, boolean control, long value);
    private static native long reg_read_fp_status(long handle, boolean control);
    private static native int reg_set_cpacr_el1(long handle, long value);
    private static native byte[] reg_read_vector(long handle, int index);
    private static native int reg_set_vector(long handle, int index, byte[] vector);
    private static native int reg_set_spsr_el1(long handle, long value);
    private static native int reg_set_pc64(long handle, long value);

    private static native int mem_write(long handle, long address, byte[] bytes);
    private static native byte[] mem_read(long handle, long address, int size);
    private static native void invalidate_code(long handle, long address, int size);

    private static native long reg_read(long handle, int index);
    private static native void reg_read_x(long handle, long[] values);
    private static native void set_step_window(long handle, long begin, long end, long skip);
    private static native void set_step_ring(long handle, boolean on);
    private static native void set_watch_ring(long handle, boolean on);
    private static native void set_kernel_pages(long handle, long address, ByteBuffer memory);
    private static native void step_on(long handle);
    private static native ByteBuffer step_ring_buffer(long handle);
    private static native long reg_read_sp64(long handle);
    private static native long reg_read_pc64(long handle);
    private static native long reg_read_nzcv(long handle);
    private static native long reg_read_cpacr_el1(long handle);

    private static native int emu_start(long handle, long pc);
    private static native int emu_stop(long handle);
    private static native void emu_interrupt(long handle);

    private static native long mem_allocated_size(long handle);
    private static native long mem_resident_size(long handle);

    private static native boolean is_stepping(long handle);
    private static native long suspend_run(long handle);
    private static native void resume_run(long handle, long run, boolean step);

    private static native void context_save(long handle, long context);
    private static native void context_restore(long handle, long context);

    private static native int getBRPs(long handle);
    private static native int getWRPs(long handle);

    private static native long getCpuContext(long handle); // _hv_vcpu_get_context
    private static native long lookupVcpu(long handle);
    private static native long getVCpus(); // find_vcpus

    public final Pointer getCpuContextPointer() {
        long peer = getCpuContext(nativeHandle);
        return peer == 0L ? Pointer.NULL : new Pointer(peer);
    }
    public final Pointer lookupVcpuPointer() {
        long peer = lookupVcpu(nativeHandle);
        return peer == 0L ? Pointer.NULL : new Pointer(peer);
    }
    public static Pointer getVCpusPointer() {
        long peer = getVCpus();
        return peer == 0 ? Pointer.NULL : new Pointer(peer);
    }

    public int getBRPs() {
        return getBRPs(nativeHandle);
    }
    public int getWRPs() {
        return getWRPs(nativeHandle);
    }

    private static native void enable_single_step(long handle, boolean status);
    public void enable_single_step(boolean status) {
        if (log.isTraceEnabled()) {
            log.trace("enable_single_step status={}", status);
        }
        enable_single_step(nativeHandle, status);
    }

    public void install_hw_breakpoint(int n, long address) {
        if (log.isTraceEnabled()) {
            log.trace("install_hw_breakpoint n={}, address=0x{}", n, Long.toHexString(address));
        }
        install_hw_breakpoint(nativeHandle, n, address);
    }
    private static native void install_hw_breakpoint(long handle, int n, long address);
    /**
     * As {@link #set_page_perms(long, long, int)} told them.
     */
    public int get_page_perms(long address) {
        return get_page_perms(nativeHandle, address);
    }
    private static native int get_page_perms(long handle, long address);
    public void disable_hw_breakpoint(int n) {
        if (log.isTraceEnabled()) {
            log.trace("disable_hw_breakpoint n={}", n);
        }
        disable_hw_breakpoint(nativeHandle, n);
    }
    private static native void disable_hw_breakpoint(long handle, int n);

    /**
     * Watches [begin, end] for the read / write hook of slot n, whose accesses go to
     * {@link HypervisorCallback#onMemoryAccess(int, long, int, long)}.
     */
    public void install_watchpoint(int n, long dbgwcr, long dbgwvr, long begin, long end, boolean isWrite) {
        install_watchpoint(nativeHandle, n, dbgwcr, dbgwvr, begin, end, isWrite);
        if (log.isDebugEnabled()) {
            log.debug("install_watchpoint n={}, dbgwvr=0x{}, dbgwcr=0x{}", n, Long.toHexString(dbgwvr), Long.toHexString(dbgwcr));
        }
    }

    public void uninstall_watchpoint(int n) {
        uninstall_watchpoint(nativeHandle, n);
    }

    private static native void install_watchpoint(long handle, int n, long dbgwcr, long dbgwvr, long begin, long end, boolean isWrite);
    private static native void uninstall_watchpoint(long handle, int n);

    private void checkReturnCode(int ret) {
        if (ret != 0) {
            throw new HypervisorException("ret=" + ret);
        }
    }

    private final long nativeHandle;

    private static Hypervisor singleInstance;

    public Hypervisor(boolean is64Bit) {
        if (is64Bit) {
            synchronized (Hypervisor.class) {
                if (singleInstance != null) {
                    throw new IllegalStateException("Only one hypervisor VM instance per process allowed.");
                }
                this.nativeHandle = nativeInitialize(true);
                singleInstance = this;
            }
        } else {
            throw new UnsupportedOperationException();
        }
    }

    public void context_save(long context) {
        context_save(nativeHandle, context);
    }

    public void context_restore(long context) {
        context_restore(nativeHandle, context);
    }

    public void setHypervisorCallback(HypervisorCallback callback) {
        if (log.isTraceEnabled()) {
            log.trace("setHypervisorCallback callback={}", callback);
        }

        int ret = setHypervisorCallback(nativeHandle, callback);
        checkReturnCode(ret);
    }

    /**
     * Gives the guest memory by whole pages of the host, for its stage 1 tables to map: see {@link Stage1PageTables}.
     *
     * @param hostAddress where the host has the memory, which has to be there until this is closed, or 0 for new memory
     */
    public void mem_map(long address, long size, long hostAddress) {
        long start = log.isTraceEnabled() ? System.currentTimeMillis() : 0;
        int ret = mem_map(nativeHandle, address, size, hostAddress);
        if (log.isTraceEnabled()) {
            log.trace("mem_map address=0x{}, size=0x{}, offset={}ms", Long.toHexString(address), Long.toHexString(size), System.currentTimeMillis() - start);
        }
        checkReturnCode(ret);
    }

    /**
     * Like {@link #mem_map(long, long, long)} with new memory, which {@link HypervisorCallback#onFirstUse(int, long)} is asked to fill
     * when the guest or the host first uses a page of it.
     *
     * @param file from 1 on, what the callback tells the memory by
     */
    public void mem_map_late(long address, long size, int file) {
        checkReturnCode(mem_map_late(nativeHandle, address, size, file));
    }

    /**
     * Fills the pages of the host at these addresses that wait for the content of the file. The others stay as they are.
     */
    public void mem_fill(long address, byte[] bytes, int file) {
        mem_fill(nativeHandle, address, bytes, file);
    }

    /**
     * The permissions of pages that are not mapped.
     */
    public static final int NOT_MAPPED = -1;

    /**
     * Tells the native code the permissions the stage 1 tables give EL0 on pages of the guest, or {@link #NOT_MAPPED}.
     */
    public void set_page_perms(long address, long size, int perms) {
        if (log.isTraceEnabled()) {
            log.trace("set_page_perms address=0x{}, size=0x{}, perms={}", Long.toHexString(address), Long.toHexString(size), perms);
        }
        set_page_perms(nativeHandle, address, size, perms);
    }

    /**
     * Tells the native code that the stage 1 tables map pages of the guest to the physical addresses from this one on, or to
     * themselves again.
     */
    public void set_physical_address(long address, long size, long physicalAddress) {
        set_physical_address(nativeHandle, address, size, physicalAddress);
    }

    /**
     * Writes to memory of {@link #mem_map(long, long, long)}, in one page of the host, whatever the pages of the guest.
     */
    public void host_write(long address, byte[] bytes) {
        host_write(nativeHandle, address, bytes);
    }

    /**
     * The stage 1 tables changed an entry the TLB may hold: the guest invalidates it before it goes on.
     */
    public void invalidate_tlb() {
        invalidate_tlb(nativeHandle);
    }

    public void mem_unmap(long address, long size) {
        long start = log.isTraceEnabled() ? System.currentTimeMillis() : 0;
        int ret = mem_unmap(nativeHandle, address, size);
        if (log.isTraceEnabled()) {
            log.trace("mem_unmap address=0x{}, size=0x{}, offset={}ms", Long.toHexString(address), Long.toHexString(size), System.currentTimeMillis() - start);
        }
        checkReturnCode(ret);
    }

    public void reg_write64(int index, long value) {
        if (index < 0 || index > 30) {
            throw new IllegalArgumentException("index=" + index);
        }
        if (log.isDebugEnabled()) {
            log.debug("reg_write64 index={}, value=0x{}, pc=0x{}", index, Long.toHexString(value), Long.toHexString(reg_read_pc64()));
        }
        int ret = reg_write(nativeHandle, index, value);
        checkReturnCode(ret);
    }

    public void reg_set_sp64(long value) {
        if (log.isDebugEnabled()) {
            log.debug("reg_set_sp64 value=0x{}", Long.toHexString(value));
        }
        int ret = reg_set_sp64(nativeHandle, value);
        checkReturnCode(ret);
    }

    public void reg_set_tpidr_el0(long value) {
        if (log.isTraceEnabled()) {
            log.trace("reg_set_tpidr_el0 value=0x{}", Long.toHexString(value));
        }
        int ret = reg_set_tpidr_el0(nativeHandle, value);
        checkReturnCode(ret);
    }

    public void reg_set_tpidrro_el0(long value) {
        if (log.isTraceEnabled()) {
            log.trace("reg_set_tpidrro_el0 value=0x{}", Long.toHexString(value));
        }
        int ret = reg_set_tpidrro_el0(nativeHandle, value);
        checkReturnCode(ret);
    }

    /**
     * Sets the full SPSR_EL1, the EL0 PSTATE while stopped in the exception vector, not just the NZCV bits.
     * HypervisorBackend64 keeps all but the flags when it writes UC_ARM64_REG_NZCV, which in unicorn holds
     * the flags only.
     */
    public void reg_set_nzcv(long value) {
        if (log.isTraceEnabled()) {
            log.trace("reg_set_nzcv value=0x{}", Long.toHexString(value));
        }
        int ret = reg_set_nzcv(nativeHandle, value);
        checkReturnCode(ret);
    }

    /**
     * @param control FPCR, otherwise FPSR
     */
    public void reg_set_fp_status(boolean control, long value) {
        int ret = reg_set_fp_status(nativeHandle, control, value);
        checkReturnCode(ret);
    }

    public long reg_read_fp_status(boolean control) {
        return reg_read_fp_status(nativeHandle, control);
    }

    public void reg_set_cpacr_el1(long value) {
        if (log.isTraceEnabled()) {
            log.trace("reg_set_cpacr_el1 value=0x{}", Long.toHexString(value));
        }
        int ret = reg_set_cpacr_el1(nativeHandle, value);
        checkReturnCode(ret);
    }

    public byte[] reg_read_vector(int index) {
        byte[] ret = reg_read_vector(nativeHandle, index);
        if (ret == null) {
            throw new HypervisorException();
        } else {
            return ret;
        }
    }

    public void reg_set_vector(int index, byte[] vector) {
        int ret = reg_set_vector(nativeHandle, index, vector);
        checkReturnCode(ret);
    }

    public void reg_set_spsr_el1(long value) {
        if (log.isTraceEnabled()) {
            log.trace("reg_set_spsr_el1 value=0x{}", Long.toHexString(value));
        }
        int ret = reg_set_spsr_el1(nativeHandle, value);
        checkReturnCode(ret);
    }

    /**
     * Sets the pc of EL0 as {@link #reg_read_pc64()} reads it: stopped at an exception of EL0, the address the guest
     * returns to.
     */
    public void reg_set_pc64(long value) {
        if (log.isTraceEnabled()) {
            log.trace("reg_set_pc64 value=0x{}", Long.toHexString(value));
        }
        int ret = reg_set_pc64(nativeHandle, value);
        checkReturnCode(ret);
    }

    public void mem_write(long address, byte[] bytes) {
        long start = log.isTraceEnabled() ? System.currentTimeMillis() : 0;
        int ret = mem_write(nativeHandle, address, bytes);
        if (log.isTraceEnabled()) {
            log.trace("mem_write address=0x{}, size={}, offset={}ms", Long.toHexString(address), bytes.length, System.currentTimeMillis() - start);
        }
        checkReturnCode(ret);
    }

    /**
     * The code at address changed: the instruction cache drops what it held of it, for the guest to fetch it anew.
     */
    public void invalidate_code(long address, int size) {
        invalidate_code(nativeHandle, address, size);
    }

    /**
     * Reads size bytes (1, 2, 4 or 8) as a little-endian value without a Java array.
     */
    public long mem_read_value(long address, int size) {
        return mem_read_value(nativeHandle, address, size);
    }

    private static native long mem_read_value(long handle, long address, int size);

    public byte[] mem_read(long address, int size) {
        long start = log.isTraceEnabled() ? System.currentTimeMillis() : 0;
        byte[] ret = mem_read(nativeHandle, address, size);
        if (log.isTraceEnabled()) {
            log.trace("mem_read address=0x{}, size={}, offset={}ms", Long.toHexString(address), size, System.currentTimeMillis() - start);
        }
        if (ret == null) {
            throw new HypervisorException();
        }
        return ret;
    }

    public long reg_read64(int index) {
        if (index < 0 || index > 30) {
            throw new IllegalArgumentException("index=" + index);
        }
        long value = reg_read(nativeHandle, index);
        if (log.isTraceEnabled()) {
            log.trace("reg_read64 index={}, value=0x{}", index, Long.toHexString(value));
        }
        return value;
    }

    /**
     * The step exceptions at [begin, end), but for the one at skip, go to {@link HypervisorCallback#onCodeStep(long)}
     * instead of handleException, and step on as {@link #step_on()} does; begin = end for none.
     */
    public void set_step_window(long begin, long end, long skip) {
        set_step_window(nativeHandle, begin, end, skip);
    }

    /**
     * Turns on or off taking the steps of {@link #set_step_window(long, long, long)} in the guest: it records the
     * registers each instruction sees into the step ring, and every VM exit first hands the steps recorded to
     * {@link HypervisorCallback#onStepRing(int, int)}. The first call installs the handler, with the ring's memory mapped
     * at {@link #STEP_RING_CONTROL}.
     */
    public void set_step_ring(boolean on) {
        set_step_ring(nativeHandle, on);
    }

    /**
     * Steps on from the instruction a step exception stopped before, with the next step exception after it: run
     * from handleException. Like unicorn, a load / store exclusive or CLREX goes through the exclusive monitor the
     * native code keeps, as every step exception clears the hardware's: a store-exclusive is done there, reported to
     * the read / write hooks and skipped.
     */
    public void step_on() {
        step_on(nativeHandle);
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
     * Turns on or off taking the watchpoints in the guest, at loads and stores of general registers: it records the
     * registers before and after the access into the step ring and steps over it, and every VM exit first hands the
     * accesses to {@link HypervisorCallback#onRingAccess(int, int, long, int, long, boolean)}. Needs the ring
     * installed by {@link #set_step_ring(boolean)}.
     */
    public void set_watch_ring(boolean on) {
        set_watch_ring(nativeHandle, on);
    }

    /**
     * The step ring's memory, native order: a control block of {@link #STEP_RING_CONTROL_SIZE} bytes, then the records,
     * {@link #STEP_RECORD_SIZE} bytes each.
     */
    public ByteBuffer step_ring_buffer() {
        return step_ring_buffer(nativeHandle);
    }

    /**
     * A record: x0-x30, sp, pc, then spsr, whose NZCV are the flags, the kind and FAR_EL1 of a watch record, 8 bytes
     * each. A step record holds the registers an instruction saw, a watch record those an access saw.
     */
    public static final int STEP_RECORD_SIZE = 36 * 8;
    public static final int STEP_RECORD_PC = 32 * 8;
    public static final int STEP_RECORD_SPSR = 33 * 8;

    /**
     * Reads X0 to X30 into values[0] to values[30] in one native call.
     */
    public void reg_read_x(long[] values) {
        reg_read_x(nativeHandle, values);
    }

    public long reg_read_sp64() {
        long sp = reg_read_sp64(nativeHandle);
        if (log.isTraceEnabled()) {
            log.trace("reg_read_sp64=0x{}", Long.toHexString(sp));
        }
        return sp;
    }

    public long reg_read_pc64() {
        long pc = reg_read_pc64(nativeHandle);
        if (log.isTraceEnabled()) {
            log.trace("reg_read_pc64=0x{}", Long.toHexString(pc));
        }
        return pc;
    }

    /**
     * Reads the full SPSR_EL1, not just the NZCV bits; HypervisorBackend64 masks the flags out of it.
     * @see #reg_set_nzcv(long)
     */
    public long reg_read_nzcv() {
        long nzcv = reg_read_nzcv(nativeHandle);
        if (log.isTraceEnabled()) {
            log.trace("reg_read_nzcv=0x{}", Long.toHexString(nzcv));
        }
        return nzcv;
    }

    public long reg_read_tpidr_el0() {
        long value = reg_read_tpidr_el0(nativeHandle);
        if (log.isTraceEnabled()) {
            log.trace("reg_read_tpidr_el0=0x{}", Long.toHexString(value));
        }
        return value;
    }

    public long reg_read_tpidrro_el0() {
        long value = reg_read_tpidrro_el0(nativeHandle);
        if (log.isTraceEnabled()) {
            log.trace("reg_read_tpidrro_el0=0x{}", Long.toHexString(value));
        }
        return value;
    }

    public long reg_read_cpacr_el1() {
        long cpacr = reg_read_cpacr_el1(nativeHandle);
        if (log.isTraceEnabled()) {
            log.trace("reg_read_cpacr_el1=0x{}", Long.toHexString(cpacr));
        }
        return cpacr;
    }

    /**
     * @return whether the run left for {@link #emu_interrupt()}, and is to go on at the pc
     */
    public boolean emu_start(long begin) {
        int ret = emu_start(nativeHandle, begin);
        if (ret == INTERRUPTED) {
            return true;
        }
        checkReturnCode(ret);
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
        if (log.isTraceEnabled()) {
            log.trace("emu_stop");
        }

        int ret = emu_stop(nativeHandle);
        checkReturnCode(ret);
    }

    /**
     * Whether the run single-steps: see {@link #enable_single_step(boolean)}.
     */
    public boolean is_stepping() {
        return is_stepping(nativeHandle);
    }

    /**
     * Suspends the run whose callback called Java, for {@link #emu_start(long)} to start others on the same vCPU, which
     * begin with its registers.
     *
     * @return the run, for {@link #resume_run(long, boolean)}.
     */
    public long suspend_run() {
        return suspend_run(nativeHandle);
    }

    /**
     * Has the run go on when its callback returns, as {@link #suspend_run()} found it but for the hooks.
     *
     * @param step whether it single-steps now.
     */
    public void resume_run(long run, boolean step) {
        resume_run(nativeHandle, run, step);
    }

    public long getMemAllocatedSize() {
        return mem_allocated_size(nativeHandle);
    }

    public long getMemResidentSize() {
        return mem_resident_size(nativeHandle);
    }

    private boolean closed;

    @Override
    public void close() {
        if (!closed) {
            synchronized (Hypervisor.class) {
                nativeDestroy(nativeHandle);
                singleInstance = null;
                closed = true;
            }
        }
    }

}
