package com.github.unidbg.signal;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.thread.RunnableTask;

public interface SignalTask extends RunnableTask {

    Number callHandler(SignalOps signalOps, AbstractEmulator<?> emulator);

    /**
     * @param limited whether the wait has a limit, such as SO_RCVTIMEO
     * @return whether a call that waits fails with EINTR after the handler, else it goes on waiting, as SA_RESTART asks for
     */
    boolean interruptsCall(boolean limited);

    /**
     * The handler has returned, after one that interrupted it jumped back to it: {@link #callHandler} does not see that.
     */
    default void onReturn(AbstractEmulator<?> emulator) {
    }

}
