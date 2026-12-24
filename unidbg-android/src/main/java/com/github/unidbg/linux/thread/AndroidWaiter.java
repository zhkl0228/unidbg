package com.github.unidbg.linux.thread;

import com.github.unidbg.Emulator;
import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.thread.AbstractWaiter;
import com.github.unidbg.thread.Waiter;

public abstract class AndroidWaiter extends AbstractWaiter implements Waiter {

    @Override
    public void onContinueRun(Emulator<?> emulator) {
    }

    /**
     * @return whether the action of the signal has SA_RESTART: the call goes on waiting where that is possible
     */
    protected static boolean isRestart(SignalTask task) {
        return ((com.github.unidbg.linux.signal.SignalTask) task).isRestart();
    }

}
