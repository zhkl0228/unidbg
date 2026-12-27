package com.github.unidbg.thread;

import com.github.unidbg.Emulator;
import com.github.unidbg.signal.SignalTask;

public interface Waiter {

    boolean canDispatch();

    void onContinueRun(Emulator<?> emulator);

    void onSignal(SignalTask task);

    /**
     * @return whether the thread waits for the next event of its loop, so its code is in the middle of nothing and holds no lock
     */
    default boolean isEventLoop() {
        return false;
    }
}
