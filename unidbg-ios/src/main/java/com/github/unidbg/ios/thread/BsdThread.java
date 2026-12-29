package com.github.unidbg.ios.thread;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.ios.MachOLoader;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.ThreadTask;
import com.sun.jna.Pointer;
import unicorn.Arm64Const;
import unicorn.ArmConst;

public class BsdThread extends ThreadTask {

    private final int threadPort;
    private final UnidbgPointer thread_start;
    private final UnidbgPointer thread;
    private final UnidbgPointer fun;
    private final UnidbgPointer arg;

    private final UnidbgPointer stack;
    private final long stackSize;
    private final int flags;
    private final UnidbgPointer tsd;

    /**
     * @param threadPort the name of its port, of which it gets the reference
     * @param stack      the highest address of its stack
     * @param stackSize  that of a stack that the system made, else its highest address again
     * @param flags      what the start of the thread is told
     * @param tsd        its data in the struct pthread
     */
    public BsdThread(Emulator<?> emulator, int tid, int threadPort, UnidbgPointer thread_start, UnidbgPointer thread, UnidbgPointer fun, UnidbgPointer arg, UnidbgPointer stack, long stackSize, int flags, UnidbgPointer tsd) {
        super(tid, emulator.getReturnAddress());
        this.threadPort = threadPort;
        this.thread_start = thread_start;
        this.thread = thread;
        this.fun = fun;
        this.arg = arg;
        this.stack = stack;
        this.stackSize = stackSize;
        this.flags = flags;
        this.tsd = tsd;
    }

    @Override
    protected Number runThread(AbstractEmulator<?> emulator) {
        Backend backend = emulator.getBackend();

        if (emulator.is32Bit()) {
            backend.reg_write(ArmConst.UC_ARM_REG_R0, this.thread.peer);
            backend.reg_write(ArmConst.UC_ARM_REG_R1, threadPort);
            backend.reg_write(ArmConst.UC_ARM_REG_R2, this.fun.peer);
            backend.reg_write(ArmConst.UC_ARM_REG_R3, this.arg == null ? 0 : this.arg.peer);
            backend.reg_write(ArmConst.UC_ARM_REG_R4, stackSize);
            backend.reg_write(ArmConst.UC_ARM_REG_R5, flags);

            backend.reg_write(ArmConst.UC_ARM_REG_SP, stack.peer);
            backend.reg_write(ArmConst.UC_ARM_REG_LR, until);
        } else {
            backend.reg_write(Arm64Const.UC_ARM64_REG_X0, this.thread.peer);
            backend.reg_write(Arm64Const.UC_ARM64_REG_X1, threadPort);
            backend.reg_write(Arm64Const.UC_ARM64_REG_X2, this.fun.peer);
            backend.reg_write(Arm64Const.UC_ARM64_REG_X3, this.arg == null ? 0 : this.arg.peer);
            backend.reg_write(Arm64Const.UC_ARM64_REG_X4, stackSize);
            backend.reg_write(Arm64Const.UC_ARM64_REG_X5, flags);
            backend.reg_write(Arm64Const.UC_ARM64_REG_TPIDRRO_EL0, tsd.peer);

            backend.reg_write(Arm64Const.UC_ARM64_REG_X29, 0); // the first frame
            backend.reg_write(Arm64Const.UC_ARM64_REG_SP, stack.peer);
            backend.reg_write(Arm64Const.UC_ARM64_REG_LR, until);
        }

        return emulator.emulate(thread_start.peer, until);
    }

    @Override
    public boolean setErrno(Emulator<?> emulator, int errno) {
        return setErrno(emulator, tsd, errno) || super.setErrno(emulator, errno);
    }

    /**
     * @param tsd the data of the thread, which has where its errno is
     * @return whether that is there already
     */
    static boolean setErrno(Emulator<?> emulator, UnidbgPointer tsd, int errno) {
        Pointer errnoPointer = tsd.getPointer(MachOLoader.__TSD_ERRNO * emulator.getPointerSize());
        if (errnoPointer == null) {
            return false;
        }
        errnoPointer.setInt(0, errno);
        return true;
    }

    @Override
    public String toThreadString() {
        return "BsdThread fun=" + fun + ", arg=" + arg + ", stack=" + stack;
    }
}
