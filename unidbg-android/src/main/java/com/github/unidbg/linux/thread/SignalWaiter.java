package com.github.unidbg.linux.thread;

import com.github.unidbg.signal.SigSet;
import com.github.unidbg.unix.thread.PollWaiter;

import java.util.function.BooleanSupplier;
import java.util.function.IntSupplier;

/**
 * Waits in rt_sigtimedwait until one of its signals comes or the time is up. The handler of another one ends the wait.
 */
public class SignalWaiter extends PollWaiter {

    private final SigSet signals;

    public SignalWaiter(SigSet signals, BooleanSupplier ready, IntSupplier call, long waitMillis) {
        super(ready, call, waitMillis);
        this.signals = signals;
    }

    public SigSet getSignals() {
        return signals;
    }

}
