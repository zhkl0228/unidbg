package com.github.unidbg.linux.thread;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;
import unicorn.Arm64Const;
import unicorn.ArmConst;

/**
 * A thread that the guest makes with clone and not with pthread_create: it goes on behind the call as the one that makes it
 * does, on its own stack, and gets 0 there.
 */
public class ClonedThread extends AndroidThread {

    /**
     * @param tls null for the thread local variables of the one that makes it
     */
    public ClonedThread(Emulator<?> emulator, int tid, UnidbgPointer stack, UnidbgPointer tls, Pointer tidptr) {
        super(tid, emulator.getReturnAddress(), tidptr);

        boolean is32Bit = emulator.is32Bit();
        int result = is32Bit ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0;
        int sp = is32Bit ? ArmConst.UC_ARM_REG_SP : Arm64Const.UC_ARM64_REG_SP;
        int threadPointer = is32Bit ? ArmConst.UC_ARM_REG_C13_C0_3 : Arm64Const.UC_ARM64_REG_TPIDR_EL0;
        Backend backend = emulator.getBackend();
        Number[] creator = {backend.reg_read(result), backend.reg_read(sp), backend.reg_read(threadPointer)};
        backend.reg_write(result, 0);
        backend.reg_write(sp, stack.peer);
        if (tls != null) {
            backend.reg_write(threadPointer, tls.peer);
        }
        saveContext(emulator);
        backend.reg_write(result, creator[0]);
        backend.reg_write(sp, creator[1]);
        backend.reg_write(threadPointer, creator[2]);
    }

    @Override
    protected Number runThread(AbstractEmulator<?> emulator) {
        throw new IllegalStateException("It goes on with the registers of its creator: " + this);
    }

    /**
     * The code behind the call sets it from the result, where it has one.
     */
    @Override
    public boolean setErrno(Emulator<?> emulator, int errno) {
        return true;
    }

    @Override
    public String toThreadString() {
        return "ClonedThread tid=" + id;
    }

}
