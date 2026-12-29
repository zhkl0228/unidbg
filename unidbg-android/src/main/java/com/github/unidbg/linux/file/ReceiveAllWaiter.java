package com.github.unidbg.linux.file;

import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.thread.CallWaiter;

import java.util.concurrent.TimeUnit;
import java.util.function.IntUnaryOperator;

/**
 * Makes a receive with MSG_WAITALL on a connection. It takes the data as it comes, and gives less than the guest asked for
 * only at the end, after an error or a signal, when the time is up, or when something else came with the data.
 */
public final class ReceiveAllWaiter extends CallWaiter {

    private final SocketIO socket;
    private final int length;
    private final boolean peek;
    private final IntUnaryOperator call;
    private final IntUnaryOperator onEnd;
    private final long startNanos = System.nanoTime();

    /**
     * @param call  receives behind as many bytes as it gets, and gives the size
     * @param onEnd gets the size of all of it, or a negative errno, and gives what the call of the guest returns
     */
    public ReceiveAllWaiter(SocketIO socket, int length, int flags, IntUnaryOperator call, IntUnaryOperator onEnd) {
        this.socket = socket;
        this.length = length;
        this.peek = (flags & SocketIO.MSG_PEEK) != 0;
        this.call = call;
        this.onEnd = onEnd;
    }

    private int count;
    private int error;
    private boolean done;

    private boolean hasEvent(int events) {
        return (socket.getPollEvents() & events) != 0;
    }

    /**
     * @return whether to receive now: a peek does that only once, as it gives the same again
     */
    private boolean canReceive() {
        return socket.canRead() && (!peek || socket.getInputSize() >= length || hasEvent(SocketIO.POLLRDHUP | SocketIO.POLLHUP | SocketIO.POLLERR));
    }

    private void take() {
        int size = call.applyAsInt(count);
        if (size > 0) {
            count += size;
        } else {
            error = size;
        }
        done = size <= 0 || peek || count >= length || socket.isReceiveOver();
    }

    private void receive() {
        while (!done && canReceive()) {
            if (count > 0 && socket.getInputSize() <= 0) { // the next call gets the end or the error
                done = true;
            } else {
                take();
            }
        }
    }

    /**
     * Ends the wait, which is an error unless there is some of the data.
     */
    private void end(int errno) {
        if (peek && socket.canRead()) {
            take();
        }
        error = -errno;
        done = true;
    }

    @Override
    public void onSignal(SignalTask task) {
        super.onSignal(task);

        receive();
        if (!done && (count > 0 || task.interruptsCall(socket.getReceiveTimeout() > 0))) {
            end(UnixEmulator.EINTR);
        }
    }

    @Override
    public void interrupt() {
        receive();
        if (!done) {
            end(UnixEmulator.EINTR);
        }
    }

    @Override
    public boolean mayDispatch() {
        return done || socket.canRead() || socket.getReceiveTimeout() > 0;
    }

    @Override
    public boolean canDispatch() {
        receive();
        long timeout = socket.getReceiveTimeout();
        if (!done && timeout > 0 && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos) >= timeout) {
            end(UnixEmulator.EAGAIN);
        }
        if (!done) {
            Thread.yield();
        }
        return done;
    }

    /**
     * @return what the call returns, once this can be dispatched
     */
    @Override
    public int getResult() {
        return onEnd.applyAsInt(count > 0 ? count : error);
    }

}
