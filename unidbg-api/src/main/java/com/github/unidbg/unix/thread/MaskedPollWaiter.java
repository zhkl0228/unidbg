package com.github.unidbg.unix.thread;

import com.github.unidbg.signal.AbstractSignalTask;
import com.github.unidbg.signal.AbstractSignals;
import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.thread.Task;

import java.util.function.BooleanSupplier;
import java.util.function.IntSupplier;

/**
 * Waits in a call that has a mask of signals of its own: the thread has that only while it waits.
 */
public class MaskedPollWaiter extends PollWaiter {

    private final AbstractSignals<?> signals;
    private final Task thread;
    private final long formerMask;

    /**
     * @param thread the one that calls
     */
    public MaskedPollWaiter(AbstractSignals<?> signals, Task thread, BooleanSupplier ready, IntSupplier call, long waitMillis) {
        super(ready, call, waitMillis);
        this.signals = signals;
        this.thread = thread;
        this.formerMask = signals.getMask(thread);
    }

    /**
     * To call once the thread has this waiter: a signal that the mask lets through can end the wait at once.
     */
    public final void setMask(long mask) {
        signals.setMask(thread, mask);
    }

    private boolean ended; // the thread has the former mask, or gets it from the handler that ends the wait

    @Override
    public void onSignal(SignalTask task) {
        if (ended) {
            return;
        }
        super.onSignal(task);

        ended = true;
        ((AbstractSignalTask) task).setReturnMask(formerMask);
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
