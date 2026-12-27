package com.github.unidbg.ios.signal;

import com.github.unidbg.arm.backend.GuestFaultException;
import com.github.unidbg.signal.AbstractSignalTask;

class SignalTask extends AbstractSignalTask {

    private final SigAction action;

    /**
     * @param info  the siginfo of the signal
     * @param fault the reason of the signal, null for another
     */
    SignalTask(int signum, SigAction action, byte[] info, GuestFaultException fault, Signals signals) {
        super(signum, action.getHandler(), action.needSigInfo() ? info : null, fault, signals);
        this.action = action;
    }

    /**
     * Also a call whose wait has a limit goes on, until that is over.
     */
    @Override
    public boolean interruptsCall(boolean limited) {
        return action.interruptsCall();
    }

    @Override
    protected long getHandlerMask() {
        return action.getHandlerMask(signum);
    }

    @Override
    protected boolean runsOnAlternateStack() {
        return action.runsOnAlternateStack();
    }

}
