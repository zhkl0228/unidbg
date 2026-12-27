package com.github.unidbg.ios;

import com.github.unidbg.signal.AbstractSignals;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.Waiter;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.syscall.SyscallNames;
import com.github.unidbg.unix.thread.CallWaiter;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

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
    private final Set<Integer> cancellable = new HashSet<>(); // the threads that wait in a cancellation point

    ThreadCancellation(SyscallNames names) {
        this.names = names;
    }

    private State getState(int tid) {
        return states.computeIfAbsent(tid, key -> new State());
    }

    /**
     * Those that have a twin for the library itself, which goes on, and the wait for a condition.
     */
    boolean isCancellationPoint(int NR) {
        String name = names.get(NR);
        return "psynch_cvwait".equals(name) || names.contains(name + "_nocancel");
    }

    /**
     * @return whether a cancellation point that the thread calls fails with EINTR at once
     */
    boolean endsCall(int tid) {
        State state = states.get(tid);
        return state != null && state.isPending();
    }

    /**
     * @param cancellationPoint whether the call is one that lets the other threads run
     */
    void onWait(int tid, boolean cancellationPoint) {
        if (cancellationPoint) {
            cancellable.add(tid);
        } else {
            cancellable.remove(tid);
        }
    }

    void mark(int tid, Task thread) {
        State state = getState(tid);
        if (state.marked) {
            return;
        }
        state.marked = true;
        Waiter waiter = AbstractSignals.getWaiter(thread);
        if (state.isPending() && waiter instanceof CallWaiter && cancellable.contains(tid)) {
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
        cancellable.remove(tid);
    }

}
