package com.github.unidbg.linux.thread;

import com.github.unidbg.Emulator;
import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;
import unicorn.Arm64Const;
import unicorn.ArmConst;

/**
 * A thread that waits for FUTEX_WAKE. It goes on as well when the word has another value, as a thread that ends clears one without
 * waking anybody.
 */
public class FutexWaiter extends AndroidWaiter {

    private Pointer uaddr;
    private Object key;
    private final int val;
    private final int bits;
    private final Long endNanos; // of System.nanoTime, null to wait without a limit
    private boolean moved;
    private boolean wokenUp;
    private boolean interrupted;

    /**
     * @param key   what a thread that wakes this one finds it by
     * @param bits  only a wake with one of them wakes the thread
     * @param nanos how long it waits at most, null for as long as it takes
     */
    public FutexWaiter(Pointer uaddr, Object key, int val, int bits, Long nanos) {
        this.uaddr = uaddr;
        this.key = key;
        this.val = val;
        this.bits = bits;
        this.endNanos = nanos == null ? null : (Long) (System.nanoTime() + nanos);
    }

    @Override
    public void onSignal(SignalTask task) {
        super.onSignal(task);
        // with a time limit not even SA_RESTART lets it go on
        if (!wokenUp && (endNanos != null || task.interruptsCall(false))) {
            interrupted = true;
        }
    }

    private boolean isTimedOut() {
        return endNanos != null && System.nanoTime() - endNanos >= 0;
    }

    @Override
    public boolean mayDispatch() {
        return wokenUp || interrupted || isTimedOut();
    }

    @Override
    public boolean canDispatch() {
        if (mayDispatch() || !moved && uaddr.getInt(0) != val) {
            return true;
        }
        if (endNanos != null) {
            Thread.yield();
        }
        return false;
    }

    @Override
    public final void onContinueRun(Emulator<?> emulator) {
        super.onContinueRun(emulator);
        int result = interrupted ? -UnixEmulator.EINTR : wokenUp ? 0 : isTimedOut() ? -UnixEmulator.ETIMEDOUT : -UnixEmulator.EAGAIN;
        emulator.getBackend().reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, result);
    }

    /**
     * @return whether the thread waits there for one of the bits
     */
    public final boolean isWaiting(Object key, int bits) {
        return !wokenUp && !interrupted && (this.bits & bits) != 0 && this.key.equals(key);
    }

    public final void wakeUp() {
        wokenUp = true;
    }

    /**
     * @param uaddr where the thread waits from now on
     */
    public final void move(Pointer uaddr, Object key) {
        this.uaddr = uaddr;
        this.key = key;
        moved = true;
    }

}
