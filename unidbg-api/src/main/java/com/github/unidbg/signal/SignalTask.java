package com.github.unidbg.signal;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.thread.RunnableTask;

public interface SignalTask extends RunnableTask {

    Number callHandler(AbstractEmulator<?> emulator);

    /**
     * @param limited whether the wait has a limit, such as SO_RCVTIMEO
     * @return whether a call that waits fails with EINTR after the handler, else it goes on waiting, as SA_RESTART asks for
     */
    boolean interruptsCall(boolean limited);

    /**
     * The handler has returned.
     *
     * @param interrupted the code that it interrupted, which goes on
     */
    void onReturn(AbstractEmulator<?> emulator, RunnableTask interrupted);

    /**
     * @return the signals that the thread blocks after the handler
     */
    long getReturnMask();

    /**
     * @return whether the stack pointer is one of the handler, which has not jumped out of it then
     */
    boolean isOnStack(long sp);

}
