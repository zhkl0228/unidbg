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

    PendingSignals() {
        super(0);
    }

    private final Map<Integer, Queue<SignalInfo>> infos = new HashMap<>();

    /**
     * Adds a signal, unless it waits already and is not one of which each is kept.
     */
    boolean add(SignalInfo info) {
        int signum = info.getSignum();
        Queue<SignalInfo> queue = infos.computeIfAbsent(signum, key -> new ArrayDeque<>());
        if (!queue.isEmpty() && !info.isQueued()) {
            return false;
        }
        addSigNumber(signum);
        return queue.add(info);
    }

    SignalInfo remove(int signum) {
        Queue<SignalInfo> queue = infos.get(signum);
        SignalInfo info = queue.remove();
        if (queue.isEmpty()) {
            removeSigNumber(signum);
        }
        return info;
    }

    /**
     * @return how many there are, of those of which each is kept all
     */
    int size() {
        return infos.values().stream().mapToInt(Queue::size).sum();
    }

}
