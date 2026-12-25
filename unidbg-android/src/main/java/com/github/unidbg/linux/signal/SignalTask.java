package com.github.unidbg.linux.signal;

import com.github.unidbg.signal.AbstractSignalTask;

class SignalTask extends AbstractSignalTask {

    private final SigAction action;

    /**
     * @param info the siginfo of the signal
     */
    SignalTask(int signum, SigAction action, byte[] info, Signals signals) {
        super(signum, action.takeHandler(), action.needSigInfo() ? info : null, signals);
        this.action = action;
    }

    /**
     * A call whose wait has a limit always ends.
     */
    @Override
    public boolean interruptsCall(boolean limited) {
        return limited || action.interruptsCall();
    }

    @Override
    protected long getHandlerMask() {
        return action.getHandlerMask(signum);
    }

}
