package com.github.unidbg.linux.signal;

import com.github.unidbg.signal.UnixSigSet;

import java.util.ArrayDeque;
import java.util.HashMap;
import java.util.Map;
import java.util.Queue;

/**
 * The signals that wait until they are not blocked or a call takes them, with the siginfo of each.
 */
class PendingSignals extends UnixSigSet {

    private static final int FIRST_REAL_TIME = 32;

    PendingSignals() {
        super(0);
    }

    private final Map<Integer, Queue<byte[]>> infos = new HashMap<>();

    /**
     * Adds a signal, unless it waits already and is not a real-time signal.
     */
    boolean add(int signum, byte[] info) {
        Queue<byte[]> queue = infos.computeIfAbsent(signum, key -> new ArrayDeque<>());
        if (!queue.isEmpty() && signum < FIRST_REAL_TIME) {
            return false;
        }
        addSigNumber(signum);
        return queue.add(info);
    }

    byte[] take(int signum) {
        Queue<byte[]> queue = infos.get(signum);
        byte[] info = queue.remove();
        if (queue.isEmpty()) {
            removeSigNumber(signum);
        }
        return info;
    }

}
