package com.github.unidbg.unix.thread;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.MemoryAccessException;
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

    /**
     * Ends the wait as a signal does, for a thread that is cancelled. Not one that nothing but its end is for.
     */
    public void interrupt() {
    }

    @Override
    public void onContinueRun(Emulator<?> emulator) {
        UnixSyscallHandler<?> handler = (UnixSyscallHandler<?>) emulator.getSyscallHandler();
        int result;
        try {
            result = getResult();
        } catch (MemoryAccessException e) {
            handler.returnBadAddress(emulator, this, e);
            return;
        }
        handler.returnResult(emulator, result);
    }

}
