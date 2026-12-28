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

    private final List<MappedFile> files = new ArrayList<>();

    @Override
    public final void mem_map_file(long address, long size, int perms, File file, long offset) throws BackendException {
        MappedFile mapped = new MappedFile(file, offset, size);
        files.add(mapped);
        mapHostMemory(address, size, perms, mapped.address);
    }

    /**
     * Gives the guest memory that the host has already, and keeps until the backend is destroyed.
     */
    protected abstract void mapHostMemory(long address, long size, int perms, long hostAddress);

    /**
     * For a backend that cannot give the guest this memory.
     */
    protected final void copyHostMemory(long address, long size, int perms, long hostAddress) {
        mem_map(address, size, perms);
        Pointer memory = new Pointer(hostAddress);
        for (long offset = 0; offset < size; offset += COPY_SIZE) {
            mem_write(address + offset, memory.getByteArray(offset, (int) Math.min(COPY_SIZE, size - offset)));
        }
    }

    private static final int COPY_SIZE = 1 << 24;

    /**
     * For the end, when nothing of the guest is left to use the files.
     */
    @Override
    public void destroy() throws BackendException {
        files.forEach(MappedFile::close);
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
