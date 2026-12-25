package com.github.unidbg.linux.signal;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * A signal that is sent, with its siginfo.
 */
public class SignalInfo {

    private static final int FIRST_REAL_TIME = 32;

    private final byte[] data;

    /**
     * @param data the siginfo, which starts with the number of the signal
     */
    public SignalInfo(byte[] data) {
        this.data = data;
    }

    final int getSignum() {
        return ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).getInt();
    }

    /**
     * @return whether it waits besides one with the same number, which makes one of the others superfluous
     */
    boolean isQueued() {
        return getSignum() >= FIRST_REAL_TIME;
    }

    /**
     * A thread gets the signal: its handler is to run next, or a call returns it.
     *
     * @return the siginfo
     */
    byte[] take() {
        return data;
    }

    /**
     * The process ignores the signal.
     */
    void onIgnored() {
    }

}
