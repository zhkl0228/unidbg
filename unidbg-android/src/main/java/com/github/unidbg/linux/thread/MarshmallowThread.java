package com.github.unidbg.linux.thread;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.linux.AndroidElfLoader;
import com.github.unidbg.linux.ThreadLocals;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.ThreadTask;
import com.sun.jna.Pointer;
import unicorn.Arm64Const;
import unicorn.ArmConst;

public class MarshmallowThread extends ThreadTask {

    protected final UnidbgPointer fn;
    protected final UnidbgPointer thread;
    private final UnidbgPointer stack;
    private final int pointerSize;

    /**
     * @param stack the highest address of the one that the guest gives the thread
     */
    public MarshmallowThread(Emulator<?> emulator, UnidbgPointer fn, UnidbgPointer thread, Pointer tidptr, int tid, UnidbgPointer stack) {
        super(tid, emulator.getReturnAddress());
        this.threadLocals = ((AndroidElfLoader) emulator.getMemory()).getThreadLocals();
        this.fn = fn;
        this.thread = thread;
        this.tidptr = tidptr;
        this.stack = stack;
        this.pointerSize = emulator.getPointerSize();
    }

    @Override
    public void setExitStatus(int status) {
        super.setExitStatus(status);

        if (tidptr != null) {
            // set tid
            tidptr.setInt(0, 0);
        }
        exitThreadLocals(); // another thread may get the memory of this one next
    }

    protected final ThreadLocals threadLocals;
    private UnidbgPointer slots, tls;

    private Pointer errno;

    @Override
    public boolean setErrno(Emulator<?> emulator, int errno) {
        if (this.errno != null) {
            this.errno.setInt(0, errno);
            return true;
        }
        return super.setErrno(emulator, errno);
    }

    @Override
    public String toThreadString() {
        return String.format("MarshmallowThread tid=%d, fn=%s, arg=%s", id, fn, thread);
    }

    /**
     * @return the thread pointer
     */
    protected UnidbgPointer startThreadLocals() {
        slots = thread.share(pointerSize == 4 ? 0x48 : 0xb0, 0);
        return tls = threadLocals.startThread(slots);
    }

    protected void exitThreadLocals() {
        threadLocals.exitThread(slots, tls);
    }

    protected Pointer getErrno() {
        return tls.share(2L * pointerSize);
    }

    @Override
    protected Number runThread(AbstractEmulator<?> emulator) {
        Backend backend = emulator.getBackend();
        UnidbgPointer tls = startThreadLocals();
        this.errno = getErrno();
        if (emulator.is32Bit()) {
            backend.reg_write(ArmConst.UC_ARM_REG_R0, UnidbgPointer.nativeValue(thread));
            backend.reg_write(ArmConst.UC_ARM_REG_SP, stack.peer);
            backend.reg_write(ArmConst.UC_ARM_REG_C13_C0_3, tls.peer);
            backend.reg_write(ArmConst.UC_ARM_REG_LR, until);
        } else {
            backend.reg_write(Arm64Const.UC_ARM64_REG_X0, UnidbgPointer.nativeValue(thread));
            backend.reg_write(Arm64Const.UC_ARM64_REG_SP, stack.peer);
            backend.reg_write(Arm64Const.UC_ARM64_REG_TPIDR_EL0, tls.peer);
            backend.reg_write(Arm64Const.UC_ARM64_REG_LR, until);
        }
        return emulator.emulate(this.fn.peer, until);
    }

    private Pointer tidptr;

    public void set_tid_address(Pointer tidptr) {
        this.tidptr = tidptr;
    }

}
