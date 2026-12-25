package com.github.unidbg.signal;

/**
 * Waits in a call that takes signals itself, before any handler and also those that the thread blocks.
 */
public interface SignalReceiver {

    SigSet getAwaitedSignals();

}
