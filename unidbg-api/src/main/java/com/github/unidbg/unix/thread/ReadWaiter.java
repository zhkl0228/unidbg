package com.github.unidbg.unix.thread;

import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.unix.UnixEmulator;

import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.IntSupplier;

/**
 * Waits until there is something to read, or a connection is there, then makes the call that had to wait for it. A signal
 * ends the wait without it, unless its action has SA_RESTART.
 */
public class ReadWaiter extends CallWaiter {

    private final BooleanSupplier canRead;
    private final IntSupplier call;
    private final long timeoutMillis;
    private final int timeoutErrno;
    private final long startNanos = System.nanoTime();

    /**
     * @param timeoutMillis 0 to wait without a limit
     * @param timeoutErrno what the call fails with when the time is up
     */
    public ReadWaiter(BooleanSupplier canRead, IntSupplier call, long timeoutMillis, int timeoutErrno) {
        this.canRead = canRead;
        this.call = call;
        this.timeoutMillis = timeoutMillis;
        this.timeoutErrno = timeoutErrno;
    }

    private boolean interrupted;
    private boolean timedOut;

    @Override
    public void onSignal(SignalTask task) {
        super.onSignal(task);

        if (task.interruptsCall(timeoutMillis > 0)) {
            interrupt();
        }
    }

    @Override
    public void interrupt() {
        if (!canRead.getAsBoolean()) {
            interrupted = true;
        }
    }

    @Override
    public boolean mayDispatch() {
        return canDispatch();
    }

    @Override
    public boolean canDispatch() {
        if (interrupted || canRead.getAsBoolean()) {
            return true;
        }
        if (timeoutMillis > 0 && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos) >= timeoutMillis) {
            timedOut = true;
            return true;
        }
        Thread.yield();
        return false;
    }

    @Override
    protected int getResult() {
        return interrupted ? -UnixEmulator.EINTR : timedOut ? -timeoutErrno : call.getAsInt();
    }

}
