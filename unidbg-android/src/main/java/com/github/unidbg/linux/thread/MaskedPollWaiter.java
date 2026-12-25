package com.github.unidbg.linux.thread;

import com.github.unidbg.linux.signal.Signals;
import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.thread.Task;
import com.github.unidbg.unix.thread.PollWaiter;

import java.util.function.BooleanSupplier;
import java.util.function.IntSupplier;

/**
 * Waits in a call that has a mask of signals of its own: the thread has that only while it waits.
 */
public class MaskedPollWaiter extends PollWaiter {

    private final Signals signals;
    private final Task thread;
    private final long formerMask;

    /**
     * @param thread the one that calls
     */
    public MaskedPollWaiter(Signals signals, Task thread, BooleanSupplier ready, IntSupplier call, long waitMillis) {
        super(ready, call, waitMillis);
        this.signals = signals;
        this.thread = thread;
        this.formerMask = signals.getMask(thread);
    }

    private boolean ended; // the thread has the former mask, or gets it from the handler that ends the wait

    @Override
    public void onSignal(SignalTask task) {
        if (ended) {
            return;
        }
        super.onSignal(task);

        ended = true;
        ((com.github.unidbg.linux.signal.SignalTask) task).setReturnMask(formerMask);
    }

    @Override
    public boolean canDispatch() {
        if (ended) {
            return true;
        }
        if (!super.canDispatch()) {
            return false;
        }
        ended = true;
        return !signals.setMask(thread, formerMask); // the handlers of the signals that the call blocked run first
    }

}
