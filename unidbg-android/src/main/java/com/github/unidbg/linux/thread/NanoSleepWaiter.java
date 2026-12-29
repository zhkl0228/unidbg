package com.github.unidbg.linux.thread;

import com.github.unidbg.Emulator;
import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.struct.TimeSpec;
import com.sun.jna.Pointer;
import unicorn.Arm64Const;
import unicorn.ArmConst;

/**
 * Waits until the time is up, or a signal ends the wait.
 */
public class NanoSleepWaiter extends AndroidWaiter {

    private final Emulator<?> emulator;
    private final Pointer rem;
    private final long endNanos; // of System.nanoTime

    /**
     * @param rem gets the time that is left when a signal comes, null for none
     */
    public NanoSleepWaiter(Emulator<?> emulator, Pointer rem, long waitNanos) {
        this.emulator = emulator;
        this.rem = rem;
        this.endNanos = System.nanoTime() + waitNanos;
    }

    private boolean onSignal;

    @Override
    public void onSignal(SignalTask task) {
        super.onSignal(task);

        if (onSignal) {
            return;
        }
        onSignal = true;

        if (rem != null) {
            TimeSpec timeSpec = TimeSpec.createTimeSpec(emulator, rem);
            timeSpec.setNanos(Math.max(endNanos - System.nanoTime(), 0));
            timeSpec.pack();
        }
    }

    @Override
    public void onContinueRun(Emulator<?> emulator) {
        super.onContinueRun(emulator);

        if (onSignal) {
            emulator.getBackend().reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, -UnixEmulator.EINTR);
        }
    }

    @Override
    public boolean mayDispatch() {
        return canDispatch();
    }

    @Override
    public boolean canDispatch() {
        if (onSignal || System.nanoTime() - endNanos >= 0) {
            return true;
        }
        Thread.yield();
        return false;
    }

}
