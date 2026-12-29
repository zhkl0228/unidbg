package com.github.unidbg.unix.thread;

import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.unix.UnixEmulator;

import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.IntSupplier;

/**
 * Waits until what the call waits for is ready, like a file of a poll or a select, or the time is up, then makes the
 * call. A signal ends the wait without it.
 */
public class PollWaiter extends CallWaiter {

    private final BooleanSupplier ready;
    private final IntSupplier call;
    private final long waitMillis;
    private final IntSupplier interruptedCall;
    private final long startNanos;

    /**
     * @param call tells the guest what is ready, and gives the result, also when the time is up
     * @param waitMillis negative to wait without a limit
     */
    public PollWaiter(BooleanSupplier ready, IntSupplier call, long waitMillis) {
        this(ready, call, waitMillis, () -> -UnixEmulator.EINTR);
    }

    /**
     * @param interruptedCall gives what the call returns when a signal ended the wait
     */
    public PollWaiter(BooleanSupplier ready, IntSupplier call, long waitMillis, IntSupplier interruptedCall) {
        this.ready = ready;
        this.call = call;
        this.waitMillis = waitMillis;
        this.interruptedCall = interruptedCall;
        this.startNanos = System.nanoTime();
    }

    private boolean interrupted;

    @Override
    public void onSignal(SignalTask task) {
        super.onSignal(task);

        interrupt();
    }

    @Override
    public void interrupt() {
        if (!ready.getAsBoolean()) {
            interrupted = true;
        }
    }

    @Override
    public boolean mayDispatch() {
        return canDispatch();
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
    protected int getResult() {
        return interrupted ? interruptedCall.getAsInt() : call.getAsInt();
    }

}
