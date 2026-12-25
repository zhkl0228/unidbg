package com.github.unidbg.signal;

/**
 * What the process does on a signal: neither of both is the default.
 */
public interface SignalAction {

    boolean hasHandler();

    boolean isIgnored();

}
