package com.github.unidbg.unix.thread;

import com.github.unidbg.Emulator;
import com.github.unidbg.thread.AbstractWaiter;
import com.github.unidbg.unix.UnixSyscallHandler;

/**
 * Waits in a system call, which returns after that.
 */
public abstract class CallWaiter extends AbstractWaiter {

    /**
     * @return what the call returns, or a negative errno. Called once, when the thread goes on
     */
    protected abstract int getResult();

    @Override
    public void onContinueRun(Emulator<?> emulator) {
        ((UnixSyscallHandler<?>) emulator.getSyscallHandler()).returnResult(emulator, getResult());
    }

}
