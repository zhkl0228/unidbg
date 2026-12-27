package com.github.unidbg.linux.thread;

import com.github.unidbg.Emulator;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;
import unicorn.Arm64Const;
import unicorn.ArmConst;

/**
 * A thread that waits for the lock of FUTEX_LOCK_PI, which the one that has it hands over. A signal does not end that.
 */
public final class FutexLockWaiter extends AndroidWaiter {

    private final Pointer uaddr;
    private final Long endNanos; // of System.nanoTime, null to wait without a limit
    private boolean owner;

    /**
     * @param nanos how long it waits at most, null for as long as it takes
     */
    public FutexLockWaiter(Pointer uaddr, Long nanos) {
        this.uaddr = uaddr;
        this.endNanos = nanos == null ? null : (Long) (System.nanoTime() + nanos);
    }

    @Override
    public boolean canDispatch() {
        return owner || endNanos != null && System.nanoTime() - endNanos >= 0;
    }

    @Override
    public void onContinueRun(Emulator<?> emulator) {
        super.onContinueRun(emulator);
        emulator.getBackend().reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, owner ? 0 : -UnixEmulator.ETIMEDOUT);
    }

    public boolean isWaiting(Pointer uaddr) {
        return !owner && this.uaddr.equals(uaddr);
    }

    /**
     * The thread has the lock now.
     */
    public void setOwner() {
        owner = true;
    }

}
