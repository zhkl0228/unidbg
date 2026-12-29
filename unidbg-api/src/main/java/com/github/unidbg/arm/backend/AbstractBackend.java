package com.github.unidbg.arm.backend;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.Cpsr;
import com.github.unidbg.debugger.BreakPoint;
import com.github.unidbg.debugger.BreakPointCallback;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.io.File;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

public abstract class AbstractBackend implements Backend {

    protected static class BreakPointImpl implements BreakPoint {
        final BreakPointCallback callback;
        final boolean thumb;
        boolean isTemporary;
        public BreakPointImpl(BreakPointCallback callback, boolean thumb) {
            this.callback = callback;
            this.thumb = thumb;
        }
        @Override
        public void setTemporary(boolean temporary) {
            this.isTemporary = temporary;
        }
        @Override
        public boolean isTemporary() {
            return isTemporary;
        }
        @Override
        public BreakPointCallback getCallback() {
            return callback;
        }
        @Override
        public boolean isThumb() {
            return thumb;
        }
    }

    private final List<HostPages> files = new ArrayList<>();

    @Override
    public final void mem_map_file(long address, long size, int perms, File file, long offset) throws BackendException {
        mem_map_file(address, size, perms, file, offset, FileChanges.NONE);
    }

    /**
     * The pages with changes are no longer those of the file, and take memory.
     */
    @Override
    public void mem_map_file(long address, long size, int perms, File file, long offset, FileChanges changes) throws BackendException {
        HostPages mapped = HostPages.map(file, offset, size);
        files.add(mapped);
        Pointer memory = mapped.getMemory();
        for (long page = 0; page < size; page += FileChanges.PAGE_SIZE) {
            if (changes.isChanged(page)) {
                changes.apply(page, memory.getByteBuffer(page, FileChanges.PAGE_SIZE).order(ByteOrder.LITTLE_ENDIAN));
            }
        }
        mapHostMemory(address, size, perms, Pointer.nativeValue(memory), false);
    }

    @Override
    public final void mem_map_ptr(long address, long size, int perms, Pointer memory) throws BackendException {
        mapHostMemory(address, size, perms, Pointer.nativeValue(memory), true);
    }

    /**
     * Gives the guest memory that the host has already.
     *
     * @param shared whether the guest may have it at another address too, and somebody uses it when the guest has it no longer
     */
    protected abstract void mapHostMemory(long address, long size, int perms, long hostAddress, boolean shared);

    /**
     * For the end, when nothing of the guest is left to use the files.
     */
    @Override
    public void destroy() throws BackendException {
        files.forEach(HostPages::close);
        files.clear();
    }

    protected void switchUserMode(boolean is64Bit) {
        if (!is64Bit) {
            Cpsr.getArm(this).switchUserMode();
        }
    }

    protected void enableVFP(boolean is64Bit) {
        if (is64Bit) {
            long value = reg_read(Arm64Const.UC_ARM64_REG_CPACR_EL1).longValue();
            value |= 0x300000; // set the FPEN bits
            reg_write(Arm64Const.UC_ARM64_REG_CPACR_EL1, value);
        } else {
            int value = reg_read(ArmConst.UC_ARM_REG_C1_C0_2).intValue();
            value |= (0xf << 20);
            reg_write(ArmConst.UC_ARM_REG_C1_C0_2, value);
            reg_write(ArmConst.UC_ARM_REG_FPEXC, 0x40000000);
        }
    }

    protected static void checkVectorRegId(int regId, boolean is64Bit) {
        if (is64Bit) {
            if (regId < Arm64Const.UC_ARM64_REG_Q0 || regId > Arm64Const.UC_ARM64_REG_Q31) {
                throw new UnsupportedOperationException("regId=" + regId);
            }
        } else {
            if (regId < ArmConst.UC_ARM_REG_D0 || regId > ArmConst.UC_ARM_REG_D31) {
                throw new UnsupportedOperationException("regId=" + regId);
            }
        }
    }

    protected static int decodeSWI(Emulator<?> emulator, Backend backend, boolean is64Bit) {
        if (is64Bit) {
            UnidbgPointer pc = UnidbgPointer.register(emulator, Arm64Const.UC_ARM64_REG_PC);
            return (pc.getInt(-4) >> 5) & 0xffff;
        } else {
            UnidbgPointer pc = UnidbgPointer.register(emulator, ArmConst.UC_ARM_REG_PC);
            boolean isThumb = ARM.isThumb(backend);
            if (isThumb) {
                return pc.getShort(-2) & 0xff;
            } else {
                return pc.getInt(-4) & 0xffffff;
            }
        }
    }

    @Override
    public void onInitialize() {
    }

    @Override
    public void removeJitCodeCache(long begin, long end) throws BackendException {
    }

    @Override
    public Map<String, Integer> getCpuFeatures() {
        return Collections.emptyMap();
    }

    @Override
    public long getMemAllocatedSize() {
        throw new UnsupportedOperationException();
    }

    @Override
    public long getMemResidentSize() {
        throw new UnsupportedOperationException();
    }

}
