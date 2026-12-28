package com.github.unidbg.arm.backend.dynarmic;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.Closeable;
import java.nio.ByteBuffer;

public class Dynarmic implements Closeable {

    private static final Logger log = LoggerFactory.getLogger(Dynarmic.class);

    /**
     * What {@link #reg_read_batch64(long[])} reads: x0-x30, sp, pc and pstate, a long each.
     */
    public static final int REGISTER_WORDS = 34;

    /**
     * A record of the step ring, in the native byte order: the registers, laid out as {@link #REGISTER_WORDS} has
     * them, as the instruction saw them, on A32 r0-r14 in the words of x0-x14 and the cpsr in that of pstate; its
     * kind, a RECORD_ constant, with the size of the instruction or of the access in the bits above 8; and the address
     * and the value of an access, the value as read or as written.
     */
    public static final int STEP_RECORD_WORDS = REGISTER_WORDS + 3;
    public static final int STEP_RECORD_SIZE = STEP_RECORD_WORDS * 8;
    public static final int STEP_RECORD_PC = 32 * 8;
    public static final int STEP_RECORD_KIND = REGISTER_WORDS * 8;
    public static final int STEP_RECORD_ADDRESS = STEP_RECORD_KIND + 8;
    public static final int STEP_RECORD_VALUE = STEP_RECORD_ADDRESS + 8;

    /**
     * The kinds of the records: a step of code the code hooks cover, a read the read hooks cover, a write the write
     * hooks cover.
     */
    public static final int RECORD_STEP = 0;
    public static final int RECORD_READ = 1;
    public static final int RECORD_WRITE = 2;

    /**
     * The accesses of {@link DynarmicCallback#onMemoryFailed(int, long, int, long)}.
     */
    public static final int ACCESS_READ = 0;
    public static final int ACCESS_WRITE = 1;
    public static final int ACCESS_FETCH = 2;

    private static native int setDynarmicCallback(long handle, DynarmicCallback callback);

    private static native long nativeInitialize(boolean is64Bit);
    private static native void nativeDestroy(long handle);

    private static native int mem_unmap(long handle, long address, long size);
    private static native int mem_map(long handle, long address, long size, int perms, long hostAddress);
    private static native int mem_protect(long handle, long address, long size, int perms);

    private static native int mem_write(long handle, long address, byte[] bytes);
    private static native void invalidate_cache_range(long handle, long address, int size);
    private static native void set_code_ranges(long handle, long[] ranges, boolean record);
    private static native void set_memory_hooks(long handle, long[] reads, long[] writes, boolean record);
    private static native void set_single_step(long handle, boolean singleStep);
    private static native void set_step_ring(long handle, ByteBuffer ring);
    private static native void reg_read_batch64(long handle, long[] values);
    private static native byte[] mem_read(long handle, long address, int size);
    private static native long mem_read_value(long handle, long address, int size);

    private static native long reg_read_pc64(long handle);
    private static native int reg_set_sp64(long handle, long value);
    private static native long reg_read_sp64(long handle);
    private static native long reg_read_nzcv(long handle);
    private static native int reg_set_nzcv(long handle, long value);
    private static native int reg_set_tpidr_el0(long handle, long value);
    private static native long reg_read_tpidr_el0(long handle);
    private static native int reg_set_tpidrro_el0(long handle, long value);
    private static native long reg_read_tpidrro_el0(long handle);
    private static native int reg_set_vector(long handle, int index, byte[] vector);
    private static native byte[] reg_read_vector(long handle, int index);

    private static native int reg_write(long handle, int index, long value);
    private static native long reg_read(long handle, int index);
    private static native int reg_read_cpsr(long handle);
    private static native int reg_write_cpsr(long handle, int value);
    private static native void reg_write_pc(long handle, long value);
    private static native int reg_write_c13_c0_3(long handle, int value);
    private static native int reg_read_c13_c0_3(long handle);

    /**
     * The floating-point status and control registers of {@link #reg_read_fp(int)}: FPSR and FPCR on A64, FPSCR on A32.
     */
    public static final int FP_FPSR = 0;
    public static final int FP_FPCR = 1;
    public static final int FP_FPSCR = 0;

    private static native long reg_read_fp(long handle, int reg);
    private static native void reg_write_fp(long handle, int reg, long value);

    private static native void suspend_run(long handle);
    private static native void resume_run(long handle);
    private static native int emu_start(long handle, long pc);
    private static native int emu_stop(long handle);
    private static native void emu_interrupt(long handle);

    private static native long context_alloc(long handle);
    private static native void context_save(long handle, long context);
    private static native void context_restore(long handle, long context);
    public static native void free(long context);

    private static native long mem_allocated_size(long handle);
    private static native long mem_resident_size(long handle);

    private final long nativeHandle;

    public Dynarmic(boolean is64Bit) {
        this.nativeHandle = nativeInitialize(is64Bit);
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

    public void setDynarmicCallback(DynarmicCallback callback) {
        if (log.isDebugEnabled()) {
            log.debug("setDynarmicCallback callback={}", callback);
        }

        int ret = setDynarmicCallback(nativeHandle, callback);
        if (ret != 0) {
            throw new DynarmicException("ret=" + ret);
        }
    }

    /**
     * Suspends the run whose callback called Java, for {@link #emu_start(long)} to start others until
     * {@link #resume_run()}: they run on a JIT of their own, which begins with the registers of the run and is the one
     * every other method is for until then.
     */
    public void suspend_run() {
        suspend_run(nativeHandle);
    }

    /**
     * Has the run suspended last go on when its callback returns, with the registers it had.
     */
    public void resume_run() {
        resume_run(nativeHandle);
    }

    /**
     * What the native emu_start gives for a run that left for {@link #emu_interrupt()}.
     */
    private static final int INTERRUPTED = 2;

    /**
     * @return whether the run left for {@link #emu_interrupt()}, and is to go on at the pc
     */
    public boolean emu_start(long begin) {
        int ret = emu_start(nativeHandle, begin);
        if (ret != 0 && ret != INTERRUPTED) {
            throw new DynarmicException("ret=" + ret);
        }
        return ret == INTERRUPTED;
    }

    /**
     * Has the run leave before an instruction whose hooks have not run, called by another thread while it runs.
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
            throw new DynarmicException("ret=" + ret);
        }
    }

    public void mem_unmap(long address, long size) {
        long start = log.isDebugEnabled() ? System.currentTimeMillis() : 0;
        int ret = mem_unmap(nativeHandle, address, size);
        if (log.isDebugEnabled()) {
            log.debug("mem_unmap address=0x{}, size=0x{}, offset={}ms", Long.toHexString(address), Long.toHexString(size), System.currentTimeMillis() - start);
        }
        if (ret != 0) {
            throw new DynarmicException("ret=" + ret);
        }
    }

    /**
     * @param hostAddress where the host has the memory, which has to be there until this is closed, or 0 for new memory
     */
    public void mem_map(long address, long size, int perms, long hostAddress) {
        long start = log.isDebugEnabled() ? System.currentTimeMillis() : 0;
        int ret = mem_map(nativeHandle, address, size, perms, hostAddress);
        if (log.isDebugEnabled()) {
            log.debug("mem_map address=0x{}, size=0x{}, perms=0b{}, offset={}ms", Long.toHexString(address), Long.toHexString(size), Integer.toBinaryString(perms), System.currentTimeMillis() - start);
        }
        if (ret != 0) {
            throw new DynarmicException("ret=" + ret);
        }
    }

    public void mem_protect(long address, long size, int perms) {
        long start = log.isDebugEnabled() ? System.currentTimeMillis() : 0;
        int ret = mem_protect(nativeHandle, address, size, perms);
        if (log.isDebugEnabled()) {
            log.debug("mem_protect address=0x{}, size=0x{}, perms=0b{}, offset={}ms", Long.toHexString(address), Long.toHexString(size), Integer.toBinaryString(perms), System.currentTimeMillis() - start);
        }
        if (ret != 0) {
            throw new DynarmicException("ret=" + ret);
        }
    }

    public void reg_set_sp64(long value) {
        if (log.isDebugEnabled()) {
            log.debug("reg_set_sp64 value=0x{}", Long.toHexString(value));
        }
        int ret = reg_set_sp64(nativeHandle, value);
        if (ret != 0) {
            throw new DynarmicException("ret=" + ret);
        }
    }

    public long reg_read_pc64() {
        long pc = reg_read_pc64(nativeHandle);
        if (log.isDebugEnabled()) {
            log.debug("reg_read_pc64=0x{}", Long.toHexString(pc));
        }
        return pc;
    }

    public long reg_read_sp64() {
        long sp = reg_read_sp64(nativeHandle);
        if (log.isDebugEnabled()) {
            log.debug("reg_read_sp64=0x{}", Long.toHexString(sp));
        }
        return sp;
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

    public void reg_set_nzcv(long value) {
        if (log.isDebugEnabled()) {
            log.debug("reg_set_nzcv value=0x{}", Long.toHexString(value));
        }
        int ret = reg_set_nzcv(nativeHandle, value);
        if (ret != 0) {
            throw new DynarmicException("ret=" + ret);
        }
    }

    public void reg_set_tpidr_el0(long value) {
        if (log.isDebugEnabled()) {
            log.debug("reg_set_tpidr_el0 value=0x{}", Long.toHexString(value));
        }
        int ret = reg_set_tpidr_el0(nativeHandle, value);
        if (ret != 0) {
            throw new DynarmicException("ret=" + ret);
        }
    }

    public void reg_set_tpidrro_el0(long value) {
        if (log.isDebugEnabled()) {
            log.debug("reg_set_tpidrro_el0 value=0x{}", Long.toHexString(value));
        }
        int ret = reg_set_tpidrro_el0(nativeHandle, value);
        if (ret != 0) {
            throw new DynarmicException("ret=" + ret);
        }
    }

    public void reg_set_vector(int index, byte[] vector) {
        int ret = reg_set_vector(nativeHandle, index, vector);
        if (ret != 0) {
            throw new DynarmicException("ret=" + ret);
        }
    }

    public byte[] reg_read_vector(int index) {
        byte[] ret = reg_read_vector(nativeHandle, index);
        if (ret == null) {
            throw new DynarmicException("ret is null");
        }
        return ret;
    }

    public void reg_write32(int index, long value) {
        if (index < 0 || index > 15) {
            throw new IllegalArgumentException("index=" + index);
        }
        value &= 0xffffffffL;
        if (log.isDebugEnabled()) {
            log.debug("reg_write32 index={}, value=0x{}", index, Long.toHexString(value));
        }
        int ret = reg_write(nativeHandle, index, value);
        if (ret != 0) {
            throw new DynarmicException("ret=" + ret);
        }
    }

    public void reg_write_c13_c0_3(int value) {
        if (log.isDebugEnabled()) {
            log.debug("reg_write_c13_c0_3 value=0x{}", Long.toHexString(value));
        }
        int ret = reg_write_c13_c0_3(nativeHandle, value);
        if (ret != 0) {
            throw new DynarmicException("ret=" + ret);
        }
    }

    public int reg_read_c13_c0_3() {
        int value = reg_read_c13_c0_3(nativeHandle);
        if (log.isDebugEnabled()) {
            log.debug("reg_read_c13_c0_3=0x{}", Integer.toHexString(value));
        }
        return value;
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
            throw new DynarmicException("ret=" + ret);
        }
    }

    public int reg_read32(int index) {
        if (index < 0 || index > 15) {
            throw new IllegalArgumentException("index=" + index);
        }
        if (log.isDebugEnabled()) {
            log.debug("reg_read32 index={}", index);
        }
        return (int) (reg_read(nativeHandle, index) & 0xffffffffL);
    }

    public int reg_read_cpsr() {
        if (log.isDebugEnabled()) {
            log.debug("reg_read_cpsr");
        }
        return reg_read_cpsr(nativeHandle);
    }

    /**
     * Writes the pc as unicorn does: on A32 its bit 0 sets the T bit. Written in a callback of the run, by a code hook
     * or a breakpoint's, the instruction the callback was for does not run, and the run goes on at the pc written.
     */
    public void reg_write_pc(long value) {
        if (log.isDebugEnabled()) {
            log.debug("reg_write_pc value=0x{}", Long.toHexString(value));
        }
        reg_write_pc(nativeHandle, value);
    }

    public void reg_write_cpsr(int value) {
        if (log.isDebugEnabled()) {
            log.debug("reg_write_cpsr value=0x{}", Integer.toHexString(value));
        }
        int ret = reg_write_cpsr(nativeHandle, value);
        if (ret != 0) {
            throw new DynarmicException("ret=" + ret);
        }
    }

    public long reg_read_fp(int reg) {
        return reg_read_fp(nativeHandle, reg);
    }

    public void reg_write_fp(int reg, long value) {
        reg_write_fp(nativeHandle, reg, value);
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

    public void mem_write(long address, byte[] bytes) {
        long start = log.isDebugEnabled() ? System.currentTimeMillis() : 0;
        int ret = mem_write(nativeHandle, address, bytes);
        if (log.isDebugEnabled()) {
            log.debug("mem_write address=0x{}, size={}, offset={}ms", Long.toHexString(address), bytes.length, System.currentTimeMillis() - start);
        }
        if (ret != 0) {
            throw new DynarmicException("ret=" + ret);
        }
    }

    /**
     * Drops the code the JIT translated from the range, written since: before the next block it runs.
     */
    public void invalidate_cache_range(long address, int size) {
        invalidate_cache_range(nativeHandle, address, size);
    }

    /**
     * The code the code hooks cover, as begin and end pairs: it runs by steps, with {@link DynarmicCallback#onStep}
     * called before each; with record, the steps are recorded in the ring {@link #set_step_ring(ByteBuffer)} installed
     * instead, and {@link DynarmicCallback#onSteps(int)} called for them a ring at a time. The debugger's single step
     * is not recorded. As unicorn has them, end is inclusive and begin > end covers every address.
     */
    public void set_code_ranges(long[] ranges, boolean record) {
        set_code_ranges(nativeHandle, ranges, record);
    }

    /**
     * The memory the read and the write hooks cover, as begin and end pairs, as unicorn has them: an access is theirs
     * by its address. {@link DynarmicCallback#onMemoryAccess} is called at each access, a read before it reads and a
     * write before it writes, and the run halts after the instruction when a hook stops it or writes the pc; with
     * record, the accesses are recorded in the ring {@link #set_step_ring(ByteBuffer)} installed instead, a read with
     * the value it read, and {@link DynarmicCallback#onSteps(int)} called for them a ring at a time.
     */
    public void set_memory_hooks(long[] reads, long[] writes, boolean record) {
        set_memory_hooks(nativeHandle, reads, writes, record);
    }

    /**
     * Whether every instruction runs by a step, with {@link DynarmicCallback#onStep} called before each: for the single
     * step of the debugger.
     */
    public void set_single_step(boolean singleStep) {
        set_single_step(nativeHandle, singleStep);
    }

    /**
     * Installs the ring, a direct buffer of {@link #STEP_RECORD_SIZE} records, that {@link #set_code_ranges(long[],
     * boolean)} and {@link #set_memory_hooks(long[], long[], boolean)} record in.
     */
    public void set_step_ring(ByteBuffer ring) {
        set_step_ring(nativeHandle, ring);
    }

    /**
     * Reads x0-x30, sp, pc and pstate, laid out as a record of the step ring. ARM64 only.
     */
    public void reg_read_batch64(long[] values) {
        reg_read_batch64(nativeHandle, values);
    }

    /**
     * The value of size bytes at the address, little-endian: a read without the array of {@link #mem_read(long, int)}.
     */
    public long mem_read_value(long address, int size) {
        return mem_read_value(nativeHandle, address, size);
    }

    public byte[] mem_read(long address, int size) {
        long start = log.isDebugEnabled() ? System.currentTimeMillis() : 0;
        byte[] ret = mem_read(nativeHandle, address, size);
        if (log.isDebugEnabled()) {
            log.debug("mem_read address=0x{}, size={}, offset={}ms", Long.toHexString(address), size, System.currentTimeMillis() - start);
        }
        if (ret == null) {
            throw new DynarmicException();
        }
        return ret;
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

}
