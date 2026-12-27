package com.github.unidbg.ios;

import com.github.unidbg.signal.AbstractSignals;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.Waiter;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.SyscallNames;
import com.github.unidbg.unix.thread.CallWaiter;

import java.util.HashMap;
import java.util.Map;

/**
 * The part of the kernel in pthread_cancel: a call that waits ends with EINTR once its thread is cancelled, and so does the
 * next one that could wait. The library then asks whether that was the reason, and ends the thread.
 */
final class ThreadCancellation {

    private static final int ASK = 0;
    private static final int ENABLE = 1;
    private static final int DISABLE = 2;

    private static final class State {
        private boolean marked;
        private boolean cancelled; // the library knows
        private boolean disabled;

        private boolean isPending() {
            return marked && !cancelled && !disabled;
        }
    }

    private final SyscallNames names;
    private final Map<Integer, State> states = new HashMap<>(); // by the id of the thread, 0 for the main one
    private final Map<Integer, Integer> waits = new HashMap<>(); // the last call of each thread that let the others run

    ThreadCancellation(SyscallNames names) {
        this.names = names;
    }

    private State getState(int tid) {
        return states.computeIfAbsent(tid, key -> new State());
    }

    /**
     * Those that have a twin for the library itself, which goes on, and the wait for a condition.
     */
    private boolean isCancellationPoint(int NR) {
        String name = names.get(NR);
        return "psynch_cvwait".equals(name) || names.contains(name + "_nocancel");
    }

    /**
     * @return whether the call that a thread makes fails with EINTR at once
     */
    boolean endsCall(int tid, int NR) {
        State state = states.get(tid);
        return state != null && state.isPending() && isCancellationPoint(NR);
    }

    void onWait(int tid, int NR) {
        waits.put(tid, NR);
    }

    void mark(int tid, Task thread) {
        State state = getState(tid);
        if (state.marked) {
            return;
        }
        state.marked = true;
        Waiter waiter = AbstractSignals.getWaiter(thread);
        if (state.isPending() && waiter instanceof CallWaiter && isCancellationPoint(waits.get(tid))) {
            ((CallWaiter) waiter).interrupt();
        }
    }

    int call(int tid, int action) {
        State state = getState(tid);
        switch (action) {
            case ENABLE:
            case DISABLE:
                state.disabled = action == DISABLE;
                return 0;
            case ASK:
                if (state.isPending()) {
                    state.cancelled = true;
                    return 0;
                }
                return -UnixEmulator.EINVAL;
            default:
                return -UnixEmulator.EINVAL;
        }
    }

    void remove(int tid) {
        states.remove(tid);
        waits.remove(tid);
    }

}
