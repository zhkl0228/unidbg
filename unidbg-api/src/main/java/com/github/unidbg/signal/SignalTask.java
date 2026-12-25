package com.github.unidbg.signal;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.thread.RunnableTask;

public interface SignalTask extends RunnableTask {

    Number callHandler(SignalOps signalOps, AbstractEmulator<?> emulator);

    /**
     * The handler has returned, after one that interrupted it jumped back to it: {@link #callHandler} does not see that.
     */
    default void onReturn(AbstractEmulator<?> emulator) {
    }

}
