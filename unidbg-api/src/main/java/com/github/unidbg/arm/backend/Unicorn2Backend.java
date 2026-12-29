package com.github.unidbg.arm.backend;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARMEmulator;
import com.github.unidbg.arm.backend.unicorn.Unicorn;
import com.github.unidbg.debugger.BreakPoint;
import com.github.unidbg.debugger.BreakPointCallback;
import com.github.unidbg.pointer.UnidbgPointer;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;
import unicorn.UnicornException;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Map;
import java.util.NavigableMap;
import java.util.TreeMap;
import java.util.function.Function;

class Unicorn2Backend extends AbstractBackend implements Backend {

    private final Emulator<?> emulator;
    private final boolean is64Bit;
    private final Unicorn unicorn;

    Unicorn2Backend(Emulator<?> emulator, boolean is64Bit) throws BackendException {
        this.emulator = emulator;
        this.is64Bit = is64Bit;
        try {
            // QEMU holds Z as ZF == 0, which its reset leaves at 0: the flags start clear instead, as on the hardware
            // backends and as Linux starts a process
            if (is64Bit) {
                this.unicorn = new Unicorn(UnicornConst.UC_ARCH_ARM64, UnicornConst.UC_MODE_ARM);
                unicorn.reg_write(Arm64Const.UC_ARM64_REG_NZCV, 0);
            } else {
                this.unicorn = new Unicorn(UnicornConst.UC_ARCH_ARM, UnicornConst.UC_MODE_ARM);
                unicorn.reg_write(ArmConst.UC_ARM_REG_CPSR, unicorn.reg_read(ArmConst.UC_ARM_REG_CPSR) & ~0xf8000000L); // NZCVQ
                enableCounters();
            }
            hookInvalidAccess(UnicornConst.UC_HOOK_MEM_READ_UNMAPPED, GuestFaultException.Kind.UNMAPPED, EventMemHook.UnmappedType.Read);
            hookInvalidAccess(UnicornConst.UC_HOOK_MEM_WRITE_UNMAPPED, GuestFaultException.Kind.UNMAPPED, EventMemHook.UnmappedType.Write);
            hookInvalidAccess(UnicornConst.UC_HOOK_MEM_FETCH_UNMAPPED, GuestFaultException.Kind.UNMAPPED, EventMemHook.UnmappedType.Fetch);
            hookInvalidAccess(UnicornConst.UC_HOOK_MEM_READ_PROT, GuestFaultException.Kind.DENIED, EventMemHook.UnmappedType.Read);
            hookInvalidAccess(UnicornConst.UC_HOOK_MEM_WRITE_PROT, GuestFaultException.Kind.DENIED, EventMemHook.UnmappedType.Write);
            hookInvalidAccess(UnicornConst.UC_HOOK_MEM_FETCH_PROT, GuestFaultException.Kind.DENIED, EventMemHook.UnmappedType.Fetch);
        } catch (UnicornException e) {
            throw new BackendException(e);
        }
    }

    /**
     * Makes the exception for the access that ends the run, to unmapped memory or not allowed by the permissions, of the
     * error, which does not name it.
     */
    private Function<UnicornException, GuestFaultException> invalidAccess;

    private void hookInvalidAccess(int type, GuestFaultException.Kind kind, EventMemHook.UnmappedType access) {
        unicorn.hook_add_new((u, address, size, value, user) -> {
            long pc = u.reg_read(is64Bit ? Arm64Const.UC_ARM64_REG_PC : ArmConst.UC_ARM_REG_PC);
            String where = ": address=0x" + Long.toHexString(address) + ", size=" + size + ", pc=" + UnidbgPointer.pointer(emulator, pc);
            invalidAccess = e -> new GuestFaultException(e.getMessage() + where, e, kind, access, address);
            return false;
        }, type, null);
    }

    private static final int UC_ARM_REG_CP_REG = 139;

    /**
     * What 32-bit user code reads of the generic timer, as Linux lets it: PL0PCTEN and PL0VCTEN of CNTKCTL.
     */
    private void enableCounters() {
        ByteBuffer cntkctl = ByteBuffer.allocate(40).order(ByteOrder.LITTLE_ENDIAN); // uc_arm_cp_reg
        cntkctl.putInt(15); // cp
        cntkctl.putInt(0); // is64
        cntkctl.putInt(0); // sec
        cntkctl.putInt(14); // crn
        cntkctl.putInt(1); // crm
        cntkctl.putInt(0); // opc1
        cntkctl.putInt(0); // opc2
        cntkctl.putInt(0); // padding
        cntkctl.putLong(CNTKCTL_COUNTERS);
        unicorn.reg_write(UC_ARM_REG_CP_REG, cntkctl.array());
    }

    private static final int CNTKCTL_COUNTERS = 3; // EL0PCTEN and EL0VCTEN: EL0 reads the counters

    /**
     * Where the reset leaves it, with what Linux lets EL0 do: UCI and UCT, which are the maintenance of the caches and
     * CTR_EL0, and DZE, the DC ZVA. The reset has nTWI already, without which unicorn could not stop at EL0: it runs a
     * WFI for that.
     */
    private static final long SCTLR = 0xc50838 | 1 << 26 | 1 << 15 | 1 << 14;

    private static final long CPACR_FPEN = 3 << 20; // no trap of the FP and SIMD registers

    /**
     * Loads, stores and branches ignore the top byte of an address, as Linux and iOS have it for 64-bit code, which may
     * keep a tag there.
     */
    private static final long TCR_TBI0 = 1L << 37;

    /**
     * Writes the system register op0 3, op1 0. Unlike a write of the pstate, or of CPACR_EL1 by an id of its own, this
     * has unicorn work out anew what it translates code for: the exception level, and whether FP traps.
     */
    private void writeSystemRegister(int crn, int crm, int op2, long value) {
        ByteBuffer register = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN); // uc_arm64_cp_reg
        register.putInt(crn);
        register.putInt(crm);
        register.putInt(3); // op0
        register.putInt(0); // op1
        register.putInt(op2);
        register.putInt(0); // padding
        register.putLong(value);
        unicorn.reg_write(Arm64Const.UC_ARM64_REG_CP_REG, register.array());
    }

    /**
     * 64-bit code runs at EL0, not at the EL1 unicorn starts at: what the kernel keeps from user code is undefined.
     */
    @Override
    public void switchUserMode() {
        if (is64Bit) {
            unicorn.reg_write(Arm64Const.UC_ARM64_REG_PSTATE, 0); // EL0t, the flags clear
            writeSystemRegister(1, 0, 0, SCTLR); // SCTLR_EL1
            writeSystemRegister(14, 1, 0, CNTKCTL_COUNTERS); // CNTKCTL_EL1
            writeSystemRegister(2, 0, 2, TCR_TBI0); // TCR_EL1
        } else {
            switchUserMode(false);
        }
    }

    @Override
    public void enableVFP() {
        if (is64Bit) {
            writeSystemRegister(1, 0, 2, CPACR_FPEN); // CPACR_EL1
        } else {
            enableVFP(false);
        }
    }

    @Override
    public byte[] reg_read_vector(int regId) throws BackendException {
        checkVectorRegId(regId, is64Bit);
        try {
            return unicorn.reg_read(regId, 16);
        } catch (UnicornException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void reg_write_vector(int regId, byte[] vector) throws BackendException {
        if (vector.length != 16) {
            throw new IllegalStateException("Invalid vector size");
        }
        checkVectorRegId(regId, is64Bit);
        try {
            unicorn.reg_write(regId, vector);
        } catch (UnicornException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public Number reg_read(int regId) throws BackendException {
        try {
            return unicorn.reg_read(regId);
        } catch (UnicornException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void reg_read_batch(int[] regIds, long[] values) throws BackendException {
        try {
            unicorn.reg_read_batch(regIds, values);
        } catch (UnicornException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void reg_write(int regId, Number value) throws BackendException {
        try {
            unicorn.reg_write(regId, is64Bit ? value.longValue() : value.intValue());
        } catch (UnicornException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public byte[] mem_read(long address, long size) throws BackendException {
        try {
            return unicorn.mem_read(address, size);
        } catch (UnicornException e) {
            throw new MemoryAccessException("mem_read", address, size, e);
        }
    }

    @Override
    public long mem_read_value(long address, int size) throws BackendException {
        try {
            return unicorn.mem_read_value(address, size);
        } catch (UnicornException e) {
            throw new MemoryAccessException("mem_read", address, size, e);
        }
    }

    /**
     * Code written over code that ran runs as written: a write from here, unlike a store of the guest's own, leaves
     * unicorn running what it translated from there before, so the translations of the bytes written go, see
     * {@link #removeTranslatedCode(long, long)}.
     */
    @Override
    public void mem_write(long address, byte[] bytes) throws BackendException {
        try {
            unicorn.mem_write(address, bytes);
        } catch (UnicornException e) {
            throw new MemoryAccessException("mem_write", address, bytes.length, e);
        }
        removeTranslatedCode(address, address + bytes.length);
    }

    @Override
    public void mem_write_value(long address, long value, int size) throws BackendException {
        try {
            unicorn.mem_write_value(address, value, size);
        } catch (UnicornException e) {
            throw new MemoryAccessException("mem_write", address, size, e);
        }
        removeTranslatedCode(address, address + size);
    }

    @Override
    public void mem_map(long address, long size, int perms) throws BackendException {
        try {
            unicorn.mem_map(address, size, perms);
        } catch (UnicornException e) {
            throw new BackendException("mem_map address=0x" + Long.toHexString(address) + ", size=" + size + ", perms=0x" + Integer.toHexString(perms), e);
        }
        if ((perms & UnicornConst.UC_PROT_EXEC) != 0) {
            markExecutable(address, address + size);
        }
    }

    @Override
    protected void mapHostMemory(long address, long size, int perms, long hostAddress, boolean shared) {
        try {
            unicorn.mem_map_ptr(address, size, perms, hostAddress);
        } catch (UnicornException e) {
            throw new BackendException("mem_map_ptr address=0x" + Long.toHexString(address) + ", size=" + size + ", perms=0x" + Integer.toHexString(perms), e);
        }
        if ((perms & UnicornConst.UC_PROT_EXEC) != 0) {
            markExecutable(address, address + size);
        }
    }

    @Override
    public void mem_protect(long address, long size, int perms) throws BackendException {
        try {
            unicorn.mem_protect(address, size, perms);
        } catch (UnicornException e) {
            throw new BackendException("mem_protect address=0x" + Long.toHexString(address) + ", size=" + size + ", perms=0x" + Integer.toHexString(perms), e);
        }
        if ((perms & UnicornConst.UC_PROT_EXEC) != 0) {
            markExecutable(address, address + size);
        } else {
            unmarkExecutable(address, address + size);
        }
    }

    @Override
    public void mem_unmap(long address, long size) throws BackendException {
        try {
            unicorn.mem_unmap(address, size);
        } catch (UnicornException e) {
            throw new BackendException("mem_unmap address=0x" + Long.toHexString(address) + ", size=" + size, e);
        }
        unmarkExecutable(address, address + size);
    }

    /**
     * Executable mappings, start to end (exclusive), kept for {@link #removeTranslatedCode(long, long)}:
     * not every mapping is in the emulator's memory map, e.g. the svc and return address trampolines.
     */
    private final TreeMap<Long, Long> executableRegions = new TreeMap<>();

    private void markExecutable(long begin, long end) {
        unmarkExecutable(begin, end);
        executableRegions.put(begin, end);
    }

    private void unmarkExecutable(long begin, long end) {
        Map.Entry<Long, Long> before = executableRegions.lowerEntry(begin);
        if (before != null && before.getValue() > begin) {
            executableRegions.put(before.getKey(), begin);
            if (before.getValue() > end) {
                executableRegions.put(end, before.getValue());
                return;
            }
        }
        NavigableMap<Long, Long> inside = executableRegions.subMap(begin, true, end, false);
        Map.Entry<Long, Long> last = inside.lastEntry();
        if (last != null && last.getValue() > end) {
            executableRegions.put(end, last.getValue());
        }
        inside.clear();
    }

    private static final long PAGE_SIZE = 0x1000;

    /**
     * Drops the translations of the executable pages in [begin, end), which unicorn translates again when they run.
     * Unicorn decides when it translates a block whether the block calls code, block and read hooks, so blocks
     * translated before such a hook was added never call it, and it runs what it translated from code written over
     * since. When this runs inside a hook, the rest of the running block is as it was translated. Stores always go
     * through unicorn's store helper, which checks write hooks when it runs, so write hooks need none of this.
     * <p>
     * Page by page, because unicorn resolves only the start of the range to its RAM block and clears the length
     * from there, which is right only within one block. The regions do not overlap: walking down from the last one that
     * starts before end visits those in the range, and a write to no executable region costs one lookup.
     */
    private void removeTranslatedCode(long begin, long end) {
        for (Map.Entry<Long, Long> region = executableRegions.lowerEntry(end); region != null && region.getValue() > begin;
             region = executableRegions.lowerEntry(region.getKey())) {
            long to = Math.min(region.getValue(), end);
            for (long page = Math.max(region.getKey(), begin); page < to; page = (page & -PAGE_SIZE) + PAGE_SIZE) {
                unicorn.removeJitCodeCache(page, Math.min((page & -PAGE_SIZE) + PAGE_SIZE, to));
            }
        }
    }

    /**
     * {@link #removeTranslatedCode(long, long)} for the addresses a code or block hook covers:
     * begin to end inclusive, or every address when begin > end.
     */
    private void removeTranslatedCodeForHook(long begin, long end) {
        if (begin > end) {
            removeTranslatedCode(0, Long.MAX_VALUE);
        } else {
            removeTranslatedCode(begin, end + 1);
        }
    }

    @Override
    public BreakPoint addBreakPoint(long address, BreakPointCallback callback, boolean thumb) {
        BreakPointImpl breakPoint = new BreakPointImpl(callback, thumb);
        unicorn.addBreakPoint(address);
        return breakPoint;
    }

    @Override
    public boolean removeBreakPoint(long address) {
        unicorn.removeBreakPoint(address);
        return true;
    }

    @Override
    public void setSingleStep(int singleStep) {
        unicorn.setSingleStep(singleStep);
    }

    @Override
    public void setFastDebug(boolean fastDebug) {
        unicorn.setFastDebug(fastDebug);
    }

    @Override
    public void removeJitCodeCache(long begin, long end) throws BackendException {
        removeTranslatedCode(begin, end);
    }

    @Override
    public void hook_add_new(final CodeHook callback, long begin, long end, Object user_data) throws BackendException {
        try {
            final Unicorn.UnHook unHook = unicorn.hook_add_new((com.github.unidbg.arm.backend.unicorn.CodeHook) (u, address, size, user) ->
                    callback.hook(Unicorn2Backend.this, address, size, user), begin, end, user_data);
            removeTranslatedCodeForHook(begin, end);
            callback.onAttach(unHook::unhook);
        } catch (UnicornException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void debugger_add(final DebugHook callback, long begin, long end, Object user_data) throws BackendException {
        try {
            final Unicorn.UnHook unHook = unicorn.debugger_add(new com.github.unidbg.arm.backend.unicorn.DebugHook() {
                @Override
                public void onBreak(Unicorn u, long address, int size, Object user) {
                    callback.onBreak(Unicorn2Backend.this, address, size, user);
                }

                @Override
                public void hook(Unicorn u, long address, int size, Object user) {
                    callback.hook(Unicorn2Backend.this, address, size, user);
                }
            }, begin, end, user_data);
            removeTranslatedCodeForHook(begin, end);
            callback.onAttach(unHook::unhook);
        } catch (UnicornException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void hook_add_new(final ReadHook callback, long begin, long end, Object user_data) throws BackendException {
        try {
            final Unicorn.UnHook unHook = unicorn.hook_add_new((com.github.unidbg.arm.backend.unicorn.ReadHook) (u, address, size, user) ->
                    callback.hook(Unicorn2Backend.this, address, size, user), begin, end, user_data);
            // Any code may load from the hooked range
            removeTranslatedCode(0, Long.MAX_VALUE);
            callback.onAttach(unHook::unhook);
        } catch (UnicornException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void hook_add_new(final WriteHook callback, long begin, long end, Object user_data) throws BackendException {
        try {
            final Unicorn.UnHook unHook = unicorn.hook_add_new((u, address, size, value, user) ->
                    callback.hook(Unicorn2Backend.this, address, size, value, user), begin, end, user_data);
            callback.onAttach(unHook::unhook);
        } catch (UnicornException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void hook_add_new(final EventMemHook callback, final int type, Object user_data) throws BackendException {
        if ((type & UnicornConst.UC_HOOK_MEM_READ_UNMAPPED) != 0) {
            hookEventMem(callback, UnicornConst.UC_HOOK_MEM_READ_UNMAPPED, user_data, EventMemHook.UnmappedType.Read);
        }
        if ((type & UnicornConst.UC_HOOK_MEM_WRITE_UNMAPPED) != 0) {
            hookEventMem(callback, UnicornConst.UC_HOOK_MEM_WRITE_UNMAPPED, user_data, EventMemHook.UnmappedType.Write);
        }
        if ((type & UnicornConst.UC_HOOK_MEM_FETCH_UNMAPPED) != 0) {
            hookEventMem(callback, UnicornConst.UC_HOOK_MEM_FETCH_UNMAPPED, user_data, EventMemHook.UnmappedType.Fetch);
        }
    }

    private void hookEventMem(final EventMemHook callback, final int type, Object user_data, final EventMemHook.UnmappedType unmappedType) {
        try {
            Map<Integer, Unicorn.UnHook> map = unicorn.hook_add_new((u, address, size, value, user) -> {
                boolean handled = callback.hook(Unicorn2Backend.this, address, size, value, user, unmappedType);
                if (handled) {
                    invalidAccess = null; // the run goes on
                }
                return handled;
            }, type, user_data);
            for (final Unicorn.UnHook unHook : map.values()) {
                callback.onAttach(unHook::unhook);
            }
        } catch (UnicornException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void hook_add_new(final InterruptHook callback, Object user_data) throws BackendException {
        try {
            final Unicorn.UnHook unHook = unicorn.hook_add_new((u, intno, user) -> {
                // The svc immediate, behind the pc; the pc of the other exceptions is at their instruction
                int swi = intno == ARMEmulator.EXCP_SWI ? decodeSWI(emulator, Unicorn2Backend.this, is64Bit) : 0;
                callback.hook(Unicorn2Backend.this, intno, swi, user);
            }, user_data);
            callback.onAttach(unHook::unhook);
        } catch (UnicornException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public void hook_add_new(final BlockHook callback, long begin, long end, Object user_data) throws BackendException {
        try {
            final Unicorn.UnHook unHook = unicorn.hook_add_new((com.github.unidbg.arm.backend.unicorn.BlockHook) (u, address, size, user) ->
                    callback.hookBlock(Unicorn2Backend.this, address, size, user), begin, end, user_data);
            removeTranslatedCodeForHook(begin, end);
            callback.onAttach(unHook::unhook);
        } catch (UnicornException e) {
            throw new BackendException(e);
        }
    }

    @Override
    public final synchronized void emu_start(long begin, long until, long timeout, long count) throws BackendException {
        try {
            interrupted = unicorn.emu_start(begin, until, timeout, count);
        } catch (UnicornException e) {
            if (invalidAccess != null) {
                GuestFaultException fault = invalidAccess.apply(e);
                invalidAccess = null;
                throw fault;
            }
            if (INVALID_INSTRUCTION.equals(e.getMessage())) {
                throw GuestFaultException.undefined(e, reg_read(is64Bit ? Arm64Const.UC_ARM64_REG_PC : ArmConst.UC_ARM_REG_PC).longValue());
            }
            throw new BackendException(e);
        }
    }

    /**
     * How 32-bit code ends at an instruction that is undefined; 64-bit code calls the interrupt hooks for it.
     */
    private static final String INVALID_INSTRUCTION = "Invalid instruction (UC_ERR_INSN_INVALID)";

    @Override
    public boolean isReentrant() {
        return true;
    }

    @Override
    public void emu_stop() throws BackendException {
        try {
            unicorn.emu_stop();
        } catch (UnicornException e) {
            throw new BackendException(e);
        }
    }

    private boolean interrupted;

    @Override
    public void emu_interrupt() {
        unicorn.emu_interrupt();
    }

    @Override
    public boolean isInterrupted() {
        return interrupted;
    }

    @Override
    public void destroy() throws BackendException {
        try {
            unicorn.closeAll();
        } catch (UnicornException e) {
            throw new BackendException(e);
        }
        super.destroy();
    }

    @Override
    public void context_restore(long context) {
        unicorn.context_restore(context);
    }

    @Override
    public void context_save(long context) {
        unicorn.context_save(context);
    }

    @Override
    public long context_alloc() {
        return unicorn.context_alloc();
    }

    @Override
    public void context_free(long context) {
        Unicorn.free(context);
    }

    @Override
    public long getMemAllocatedSize() {
        return unicorn.getMemAllocatedSize();
    }

    @Override
    public long getMemResidentSize() {
        return unicorn.getMemResidentSize();
    }
}
