package com.github.unidbg.linux.thread;

import com.github.unidbg.Emulator;
import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;
import unicorn.Arm64Const;
import unicorn.ArmConst;

public abstract class FutexWaiter extends AndroidWaiter {

    private final Pointer uaddr;
    private final int val;

    public FutexWaiter(Pointer uaddr, int val) {
        this.uaddr = uaddr;
        this.val = val;
    }

    private boolean interrupted;

    @Override
    public void onSignal(SignalTask task) {
        super.onSignal(task);

        if (!wokenUp && isInterruptedBy(task)) {
            interrupted = true;
        }
    }

    /**
     * @return whether the signal ends the wait
     */
    protected abstract boolean isInterruptedBy(SignalTask task);

    @Override
    public boolean canDispatch() {
        if (wokenUp || interrupted) {
            return true;
        }
        int old = uaddr.getInt(0);
        return old != val;
    }

    @Override
    public final void onContinueRun(Emulator<?> emulator) {
        super.onContinueRun(emulator);

        if (interrupted) {
            emulator.getBackend().reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, -UnixEmulator.EINTR);
        } else if (wokenUp) {
            emulator.getBackend().reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, 0);
        } else {
            onContinueRunInternal(emulator);
        }
    }

    protected void onContinueRunInternal(Emulator<?> emulator) {
    }

    protected boolean wokenUp;

    public boolean wakeUp(Pointer uaddr) {
        if (!interrupted && this.uaddr.equals(uaddr)) {
            this.wokenUp = true;
            return true;
        } else {
            return false;
        }
    }

}
