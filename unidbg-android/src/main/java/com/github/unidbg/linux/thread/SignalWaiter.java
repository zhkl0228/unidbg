package com.github.unidbg.linux.thread;

import com.github.unidbg.signal.SigSet;
import com.github.unidbg.signal.SignalReceiver;
import com.github.unidbg.unix.thread.PollWaiter;

import java.util.function.BooleanSupplier;
import java.util.function.IntSupplier;

/**
 * Waits in rt_sigtimedwait until one of its signals comes or the time is up. The handler of another one ends the wait.
 */
public class SignalWaiter extends PollWaiter implements SignalReceiver {

    private final SigSet signals;

    public SignalWaiter(SigSet signals, BooleanSupplier ready, IntSupplier call, long waitMillis) {
        super(ready, call, waitMillis);
        this.signals = signals;
    }

    @Override
    public SigSet getAwaitedSignals() {
        return signals;
    }

}
