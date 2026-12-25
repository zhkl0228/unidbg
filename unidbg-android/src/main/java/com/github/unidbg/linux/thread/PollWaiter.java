package com.github.unidbg.linux.thread;

import com.github.unidbg.Emulator;
import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.unix.UnixEmulator;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.IntSupplier;

/**
 * Waits until what the call waits for is ready, like a file of a poll or a select, or the time is up, then makes the
 * call. A signal ends the wait without it.
 */
public class PollWaiter extends AndroidWaiter {

    private final BooleanSupplier ready;
    private final IntSupplier call;
    private final long waitMillis;
    private final long startNanos;

    /**
     * @param call tells the guest what is ready, and gives the result, also when the time is up
     * @param waitMillis negative to wait without a limit
     */
    public PollWaiter(BooleanSupplier ready, IntSupplier call, long waitMillis) {
        this.ready = ready;
        this.call = call;
        this.waitMillis = waitMillis;
        this.startNanos = System.nanoTime();
    }

    private boolean interrupted;

    @Override
    public void onSignal(SignalTask task) {
        super.onSignal(task);

        if (!ready.getAsBoolean()) {
            interrupted = true;
        }
    }

    @Override
    public boolean canDispatch() {
        if (interrupted || ready.getAsBoolean()) {
            return true;
        }
        if (waitMillis >= 0 && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos) >= waitMillis) {
            return true;
        }
        Thread.yield();
        return false;
    }

    @Override
    public void onContinueRun(Emulator<?> emulator) {
        super.onContinueRun(emulator);

        emulator.getBackend().reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, interrupted ? -UnixEmulator.EINTR : call.getAsInt());
    }

}
