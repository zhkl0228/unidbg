package com.github.unidbg.ios.thread;

import com.github.unidbg.signal.AbstractSignals;
import com.github.unidbg.signal.SigSet;
import com.github.unidbg.signal.SignalReceiver;
import com.github.unidbg.thread.Task;
import com.github.unidbg.unix.thread.MaskedPollWaiter;

import java.util.function.BooleanSupplier;
import java.util.function.IntSupplier;

/**
 * Waits in sigwait until one of its signals comes. The handlers of others run once the wait is over.
 */
public class SignalWaiter extends MaskedPollWaiter implements SignalReceiver {

    private final SigSet awaited;

    public SignalWaiter(AbstractSignals<?> signals, Task thread, SigSet awaited, BooleanSupplier ready, IntSupplier call) {
        super(signals, thread, ready, call, -1);
        this.awaited = awaited;
    }

    @Override
    public SigSet getAwaitedSignals() {
        return awaited;
    }

}
