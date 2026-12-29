package com.github.unidbg.thread;

import com.github.unidbg.Emulator;
import com.github.unidbg.signal.SignalTask;

public interface Waiter {

    boolean canDispatch();

    /**
     * Asked for a thread of another process than the one that has its memory in the backend, before that is changed.
     *
     * @return whether {@link #canDispatch()} has to be asked, which may read memory: a waiter that does not need it for the answer
     * gives it here
     */
    default boolean mayDispatch() {
        return true;
    }

    void onContinueRun(Emulator<?> emulator);

    void onSignal(SignalTask task);

    /**
     * The thread ends while it waits, for example with its process.
     */
    default void onThreadEnd() {
    }

    /**
     * @return whether the thread waits for the next event of its loop, so its code is in the middle of nothing and holds no lock
     */
    default boolean isEventLoop() {
        return false;
    }
}
