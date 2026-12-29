package com.github.unidbg.arm.backend;

import com.github.unidbg.debugger.BreakPoint;
import com.github.unidbg.debugger.BreakPointCallback;

import com.sun.jna.Pointer;

import java.io.File;
import java.util.Map;

public interface Backend {

    /**
     * Called after the backend is constructed to perform any additional initialization,
     * such as mapping exception vector tables (hypervisor) or setting up initial CPU state.
     */
    void onInitialize();

    /**
     * Switches the CPU to user mode (EL0/USR).
     * On AArch32 this updates the CPSR mode bits; on AArch64 backends this is typically a no-op
     * since only user-mode emulation is supported.
     */
    void switchUserMode();

    /**
     * Enables the VFP (Vector Floating-Point) and Advanced SIMD (NEON) coprocessor.
     * On AArch64 this sets the FPEN bits in CPACR_EL1;
     * on AArch32 this configures C1_C0_2 and FPEXC registers.
     */
    void enableVFP();

    /**
     * Reads the value of a CPU register.
     *
     * @param regId register ID, typically from {@code unicorn.ArmConst} or {@code unicorn.Arm64Const}
     * @return the register value as a {@link Number} (Integer for 32-bit, Long for 64-bit)
     * @throws BackendException if the register read fails
     */
    Number reg_read(int regId) throws BackendException;

    /**
     * Reads several CPU registers, values[i] from regIds[i], in one native call where the backend has one: for a
     * hook that reads many registers on every instruction.
     *
     * @param regIds register IDs, as for {@link #reg_read(int)}
     * @param values the register values, at least as long as regIds
     * @throws BackendException if a register read fails
     */
    default void reg_read_batch(int[] regIds, long[] values) throws BackendException {
        for (int i = 0; i < regIds.length; i++) {
            values[i] = reg_read(regIds[i]).longValue();
        }
    }

    /**
     * Reads a 128-bit SIMD/FP vector register.
     *
     * @param regId vector register ID (e.g., UC_ARM64_REG_Q0..Q31 or UC_ARM_REG_D0..D15)
     * @return 16-byte array containing the vector register value
     * @throws BackendException if the register read fails
     */
    byte[] reg_read_vector(int regId) throws BackendException;

    /**
     * Writes a 128-bit SIMD/FP vector register.
     *
     * @param regId  vector register ID
     * @param vector 16-byte array containing the value to write
     * @throws BackendException if the register write fails
     */
    void reg_write_vector(int regId, byte[] vector) throws BackendException;

    /**
     * Writes a value to a CPU register.
     *
     * @param regId register ID
     * @param value the value to write (truncated to 32-bit for AArch32)
     * @throws BackendException if the register write fails
     */
    void reg_write(int regId, Number value) throws BackendException;

    /**
     * Reads a range of bytes from emulated memory.
     *
     * @param address starting guest virtual address
     * @param size    number of bytes to read
     * @return byte array containing the memory contents
     * @throws BackendException if the address is unmapped or read fails
     */
    byte[] mem_read(long address, long size) throws BackendException;

    /** Reads an unsigned 1, 2, 4 or 8 byte little-endian value without requiring
     * a temporary array from backends with scalar memory access support. */
    default long mem_read_value(long address, int size) throws BackendException {
        if (size != 1 && size != 2 && size != 4 && size != 8) {
            throw new IllegalArgumentException("Invalid scalar size: " + size);
        }
        byte[] bytes = mem_read(address, size);
        long value = 0;
        for (int i = 0; i < size; i++) {
            value |= (bytes[i] & 0xffL) << (i * 8);
        }
        return value;
    }

    /**
     * Writes a byte array into emulated memory. Code written over code that ran runs as written: a backend that
     * translates code, or a CPU that caches it, drops what it had of the bytes written.
     *
     * @param address starting guest virtual address
     * @param bytes   data to write
     * @throws BackendException if the address is unmapped or write fails
     */
    void mem_write(long address, byte[] bytes) throws BackendException;

    /** Writes the low 1, 2, 4 or 8 bytes in little-endian order. */
    default void mem_write_value(long address, long value, int size) throws BackendException {
        if (size != 1 && size != 2 && size != 4 && size != 8) {
            throw new IllegalArgumentException("Invalid scalar size: " + size);
        }
        byte[] bytes = new byte[size];
        for (int i = 0; i < size; i++) {
            bytes[i] = (byte) (value >>> (i * 8));
        }
        mem_write(address, bytes);
    }

    /**
     * Maps a region of emulated memory. The address and size must be page-aligned.
     * The backing host memory is allocated lazily via {@code mmap(MAP_ANONYMOUS)}.
     *
     * @param address page-aligned starting guest virtual address
     * @param size    page-aligned size in bytes
     * @param perms   permissions bitmask (combination of UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
     * @throws BackendException if alignment is invalid or mapping fails
     */
    void mem_map(long address, long size, int perms) throws BackendException;

    /**
     * Like {@link #mem_map(long, long, int)}, with the content of a file: it takes memory only for the pages that are used, and shares
     * those that nobody writes to with whoever has the file open. What is written there does not go to the file, which has to stay as
     * it is until the backend is destroyed.
     *
     * @param address page-aligned starting guest virtual address
     * @param size    page-aligned size in bytes, which the file has from the offset on
     * @param perms   permissions bitmask (combination of UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
     * @param offset  where the content begins in the file, a multiple of the pages of the guest
     * @throws BackendException if alignment is invalid or mapping fails
     */
    void mem_map_file(long address, long size, int perms, File file, long offset) throws BackendException;

    /**
     * Like {@link #mem_map_file(long, long, int, File, long)}, with changes to the content. The size is a multiple of
     * {@link FileChanges#PAGE_SIZE} if there are any.
     */
    void mem_map_file(long address, long size, int perms, File file, long offset, FileChanges changes) throws BackendException;

    /**
     * Like {@link #mem_map(long, long, int)}, with memory of the host, which the guest may have at several addresses. It has to be
     * there until the guest has it at none of them, or the backend is destroyed.
     *
     * @param address page-aligned starting guest virtual address
     * @param size    page-aligned size in bytes
     * @param perms   permissions bitmask (combination of UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC)
     * @param memory  aligned as the pages of the guest. The memory of the host's pages that it begins and ends in has to be there too
     * @throws BackendException if alignment is invalid or mapping fails
     */
    void mem_map_ptr(long address, long size, int perms, Pointer memory) throws BackendException;

    /**
     * Changes the access permissions of an existing memory mapping.
     *
     * @param address page-aligned starting guest virtual address
     * @param size    page-aligned size in bytes
     * @param perms   new permissions bitmask
     * @throws BackendException if the region is not mapped or operation fails
     */
    void mem_protect(long address, long size, int perms) throws BackendException;

    /**
     * Unmaps a previously mapped memory region and releases the associated host memory.
     *
     * @param address page-aligned starting guest virtual address
     * @param size    page-aligned size in bytes
     * @throws BackendException if the region is not mapped or unmapping fails
     */
    void mem_unmap(long address, long size) throws BackendException;

    /**
     * Adds a software breakpoint at the given address.
     *
     * @param address  guest virtual address to break on
     * @param callback optional callback invoked when the breakpoint is hit, may be {@code null}
     * @param thumb    {@code true} if the breakpoint targets a Thumb instruction (AArch32 only)
     * @return a {@link BreakPoint} handle that can be used to query or modify the breakpoint
     */
    BreakPoint addBreakPoint(long address, BreakPointCallback callback, boolean thumb);

    /**
     * Removes a previously added breakpoint.
     *
     * @param address guest virtual address of the breakpoint to remove
     * @return {@code true} if the breakpoint was found and removed
     */
    boolean removeBreakPoint(long address);

    /**
     * Configures single-step execution. After calling this, the emulator will
     * break after executing the specified number of instructions.
     *
     * @param singleStep number of instructions to execute before breaking; 0 to disable
     */
    void setSingleStep(int singleStep);

    /**
     * Toggles fast debug mode. When enabled, the debugger hook skips per-instruction
     * callbacks and only breaks on breakpoints or single-step events, improving performance.
     *
     * @param fastDebug {@code true} to enable fast debug mode
     */
    void setFastDebug(boolean fastDebug);

    /**
     * Invalidates the JIT code cache for the specified address range, and the CPU's instruction cache for a backend
     * that runs the code on the CPU. Should be called after the guest modified code by its own stores, as its
     * cacheflush asks: code written by {@link #mem_write(long, byte[])} needs none of this.
     *
     * @param begin start address of the range (inclusive)
     * @param end   end address of the range (exclusive)
     * @throws BackendException if the operation fails
     */
    void removeJitCodeCache(long begin, long end) throws BackendException;

    /**
     * Registers a hook that is called for every instruction executed within the given address range.
     *
     * @param callback  the code hook callback
     * @param begin     start address of the hook range (inclusive)
     * @param end       end address of the hook range (inclusive)
     * @param user_data arbitrary user data passed to the callback
     * @throws BackendException if hook registration fails
     */
    void hook_add_new(CodeHook callback, long begin, long end, Object user_data) throws BackendException;

    /**
     * Registers a debugger hook that handles breakpoints and single-step events
     * within the given address range.
     *
     * @param callback  the debug hook callback
     * @param begin     start address of the hook range (inclusive)
     * @param end       end address of the hook range (inclusive)
     * @param user_data arbitrary user data passed to the callback
     * @throws BackendException if hook registration fails
     */
    void debugger_add(DebugHook callback, long begin, long end, Object user_data) throws BackendException;

    /**
     * Registers a hook for memory read events within the given address range.
     *
     * @param callback  the read hook callback
     * @param begin     start address of the hook range (inclusive)
     * @param end       end address of the hook range (inclusive)
     * @param user_data arbitrary user data passed to the callback
     * @throws BackendException if hook registration fails
     */
    void hook_add_new(ReadHook callback, long begin, long end, Object user_data) throws BackendException;

    /**
     * Registers a hook for memory write events within the given address range.
     *
     * @param callback  the write hook callback
     * @param begin     start address of the hook range (inclusive)
     * @param end       end address of the hook range (inclusive)
     * @param user_data arbitrary user data passed to the callback
     * @throws BackendException if hook registration fails
     */
    void hook_add_new(WriteHook callback, long begin, long end, Object user_data) throws BackendException;

    /**
     * Registers a hook for invalid memory access events (unmapped or protection violations).
     *
     * @param callback  the event memory hook callback
     * @param type      bitmask of event types (e.g., UC_HOOK_MEM_READ_UNMAPPED, UC_HOOK_MEM_WRITE_UNMAPPED)
     * @param user_data arbitrary user data passed to the callback
     * @throws BackendException if hook registration fails
     */
    void hook_add_new(EventMemHook callback, int type, Object user_data) throws BackendException;

    /**
     * Registers a hook for CPU interrupt/exception events (SVC, HVC, etc.).
     *
     * @param callback  the interrupt hook callback
     * @param user_data arbitrary user data passed to the callback
     * @throws BackendException if hook registration fails
     */
    void hook_add_new(InterruptHook callback, Object user_data) throws BackendException;

    /**
     * Registers a hook that is called at the beginning of each basic block
     * within the given address range.
     *
     * @param callback  the block hook callback
     * @param begin     start address of the hook range (inclusive)
     * @param end       end address of the hook range (inclusive)
     * @param user_data arbitrary user data passed to the callback
     * @throws BackendException if hook registration fails
     */
    void hook_add_new(BlockHook callback, long begin, long end, Object user_data) throws BackendException;

    /**
     * Starts emulation of machine code.
     *
     * @param begin   guest virtual address where emulation starts
     * @param until   guest virtual address where emulation stops (the instruction at this address is NOT executed)
     * @param timeout maximum duration in microseconds; 0 for no limit
     * @param count   maximum number of instructions to emulate; 0 for no limit
     * @throws BackendException if emulation fails
     */
    void emu_start(long begin, long until, long timeout, long count) throws BackendException;

    /**
     * Stops the current emulation. Typically called from within a hook callback.
     *
     * @throws BackendException if the operation fails
     */
    void emu_stop() throws BackendException;

    /**
     * Has the emulation that runs leave for other code, to go on at its pc later: unlike the other methods, for another
     * thread to call. It leaves between two instructions, the code hooks of the next one not called yet, and not for a
     * request that comes as it starts, so the caller asks again while it runs. {@link #isInterrupted()} tells, and an
     * exclusive load has lost its reservation.
     */
    void emu_interrupt();

    /**
     * @return whether the last {@link #emu_start} returned for {@link #emu_interrupt()}, the code not at its end
     */
    boolean isInterrupted();

    /**
     * @return whether 64-bit code can use the instructions for AES, SHA1 and SHA256, which not every CPU has that runs the
     * code itself
     */
    default boolean hasCryptoInstructions() {
        return true;
    }

    /**
     * Releases all resources associated with this backend, including the underlying
     * engine, mapped memory, and registered hooks. The backend must not be used after this call.
     *
     * @throws BackendException if cleanup fails
     */
    void destroy() throws BackendException;

    /**
     * Restores the CPU context from a previously saved snapshot.
     *
     * @param context handle returned by {@link #context_alloc()}
     * @see #context_save(long)
     */
    void context_restore(long context);

    /**
     * Saves the current CPU context (registers and internal metadata) into the given snapshot.
     *
     * @param context handle returned by {@link #context_alloc()}
     * @see #context_restore(long)
     */
    void context_save(long context);

    /**
     * Allocates a new CPU context snapshot that can be used with
     * {@link #context_save(long)} and {@link #context_restore(long)}.
     *
     * @return an opaque handle representing the allocated context
     * @see #context_free(long)
     */
    long context_alloc();

    /**
     * Frees a previously allocated CPU context snapshot.
     *
     * @param context handle returned by {@link #context_alloc()}
     */
    void context_free(long context);

    /**
     * Returns the CPU feature flags supported by the backend.
     * <p>
     * <a href="https://github.com/google/cpu_features/blob/main/src/impl_aarch64_macos_or_iphone.c">arm64_features</a>
     * hw.optional.floatingpoint
     * hw.optional.AdvSIMD
     * hw.optional.arm.AdvSIMD
     * hw.optional.arm.FEAT_AES
     * hw.optional.arm.FEAT_PMULL
     * hw.optional.arm.FEAT_SHA1
     * hw.optional.arm.FEAT_SHA256
     * hw.optional.armv8_crc32
     * hw.optional.arm.FEAT_LSE
     * hw.optional.arm.FEAT_FP16
     * hw.optional.arm.AdvSIMD_HPFPCvt
     * hw.optional.arm.FEAT_RDM
     * hw.optional.arm.FEAT_JSCVT
     * hw.optional.arm.FEAT_FCMA
     * hw.optional.arm.FEAT_LRCPC
     * hw.optional.arm.FEAT_DPB
     * hw.optional.arm.FEAT_SHA3
     * hw.optional.arm.FEAT_DotProd
     * hw.optional.arm.FEAT_SHA512
     * hw.optional.arm.FEAT_FHM
     * hw.optional.arm.FEAT_DIT
     * hw.optional.arm.FEAT_LSE2
     * hw.optional.arm.FEAT_FlagM
     * hw.optional.arm.FEAT_SSBS
     * hw.optional.arm.FEAT_SB
     * hw.optional.arm.FEAT_FlagM2
     * hw.optional.arm.FEAT_FRINTTS
     * hw.optional.arm.FEAT_I8MM
     * hw.optional.arm.FEAT_BF16
     * hw.optional.arm.FEAT_BTI
     *
     * @return a map of feature name to value (1 if supported, 0 otherwise)
     */
    Map<String, Integer> getCpuFeatures();

    /**
     * Returns the total virtual memory size allocated via {@link #mem_map(long, long, int)},
     * {@link #mem_map_file(long, long, int, File, long, FileChanges)} and {@link #mem_map_ptr(long, long, int, Pointer)}.
     * <p>
     * This is the sum of all mapped pages tracked by the backend's native memory hash table.
     * For unicorn2, this is computed from {@code uc_mem_regions()}.
     *
     * @return total allocated memory in bytes
     */
    long getMemAllocatedSize();

    /**
     * Returns the actual physical memory resident in RAM.
     * <p>
     * On macOS/Linux, this uses {@code mincore()} to check which pages are actually
     * backed by physical memory, since {@code mmap(MAP_ANONYMOUS)} allocates lazily.
     * Only pages that have been read from or written to will be counted, and those of a mapped file that the
     * system has in memory, whoever read them.
     * <p>
     * On Windows (dynarmic) and unicorn2 (QEMU-based), host memory pointers are not
     * accessible, so this returns the same value as {@link #getMemAllocatedSize()}.
     *
     * @return resident memory in bytes
     */
    long getMemResidentSize();

    /**
     * Returns whether this backend runs on Apple's Hypervisor.framework.
     * Hypervisor backends have hardware-accelerated execution but certain limitations
     * (e.g., only one VM instance per process, AArch64 only).
     *
     * @return {@code true} if this is a hypervisor backend
     */
    default boolean isHypervisor() {
        return false;
    }

    /**
     * @return whether a callback of a run may start another run, which ends before the callback returns: see
     * {@link #suspendRun()}.
     */
    default boolean isReentrant() {
        return false;
    }

    /**
     * Suspends the run whose callback called Java, for Java to start others, which begin with its registers.
     *
     * @return what has the run go on as it was when its callback returns, called after the others ended.
     */
    default Runnable suspendRun() {
        long context = context_alloc();
        context_save(context);
        return () -> {
            context_restore(context);
            context_free(context);
        };
    }

    /**
     * From now on all registers are those of the instruction when an access faults: the guest has a handler, after which
     * its code goes on there. Those that are so anyway have nothing to do.
     */
    default void enableExactFaults() {
    }

}
