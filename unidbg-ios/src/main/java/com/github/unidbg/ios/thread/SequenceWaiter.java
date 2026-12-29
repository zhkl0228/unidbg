package com.github.unidbg.ios.thread;

import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.thread.CallWaiter;

/**
 * Waits until another thread grants what this one asks for, or the time is up. A signal does not end that.
 */
public class SequenceWaiter extends CallWaiter {

    private final int sequence;
    private final int threadPort;

    private Long deadline; // of System.nanoTime
    private Runnable onLeave;

    private boolean granted;
    private boolean interrupted;
    private int result;

    /**
     * @param sequence the number of the request, which gives those for one lock their order
     */
    public SequenceWaiter(int sequence, int threadPort) {
        this.sequence = sequence;
        this.threadPort = threadPort;
    }

    /**
     * @param nanos   0 to wait without a limit
     * @param onLeave called when the thread goes on without a grant, or ends
     */
    public final void setLimit(long nanos, Runnable onLeave) {
        this.deadline = nanos == 0 ? null : System.nanoTime() + nanos;
        this.onLeave = onLeave;
    }

    public final int getSequence() {
        return sequence;
    }

    public final int getThreadPort() {
        return threadPort;
    }

    /**
     * @param result what the call of the thread returns
     */
    public final void grant(int result) {
        this.granted = true;
        this.result = result;
    }

    public final boolean isGranted() {
        return granted;
    }

    @Override
    public final void interrupt() {
        interrupted = !granted;
    }

    @Override
    public final boolean canDispatch() {
        return granted || interrupted || deadline != null && System.nanoTime() - deadline >= 0;
    }

    @Override
    public final boolean mayDispatch() {
        return canDispatch();
    }

    @Override
    public final void onThreadEnd() {
        if (!granted) {
            onLeave.run();
        }
    }

    @Override
    public final int getResult() {
        if (granted) {
            return result;
        }
        onLeave.run();
        return interrupted ? -UnixEmulator.EINTR : -UnixEmulator.ETIMEDOUT;
    }

}
