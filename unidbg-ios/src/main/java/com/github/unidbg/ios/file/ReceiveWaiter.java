package com.github.unidbg.ios.file;

import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.thread.CallWaiter;

import java.util.concurrent.TimeUnit;
import java.util.function.IntUnaryOperator;

/**
 * Receives from a connection with MSG_WAITALL. When all of the data fits into the buffer of the socket, this waits until it
 * is there, and leaves it where it is when a signal or the time ends that. Else it takes what there is, and waits for the
 * rest: then these give the guest what was taken.
 */
public final class ReceiveWaiter extends CallWaiter {

    private final SocketIO socket;
    private final int length;
    private final boolean peek;
    private final int firstLength; // how much has to be there for the first part
    private final IntUnaryOperator call;
    private final IntUnaryOperator onEnd;

    /**
     * @param call  receives behind as many bytes as it gets, and gives the size
     * @param onEnd gets the size of all of it, or a negative errno, and gives what the call of the guest returns
     */
    public ReceiveWaiter(SocketIO socket, int length, int flags, IntUnaryOperator call, IntUnaryOperator onEnd) {
        this.socket = socket;
        this.length = length;
        this.peek = (flags & SocketIO.MSG_PEEK) != 0;
        this.firstLength = (flags & SocketIO.MSG_DONTWAIT) != 0 || length > socket.getReceiveBufferSize() ? 1 : length;
        this.call = call;
        this.onEnd = onEnd;
    }

    private int count;
    private int error;
    private boolean started;
    private boolean done;
    private int available;
    private long startNanos = System.nanoTime(); // of the wait, for which each arrival starts another one

    /**
     * @return whether some of the data was taken: then this waits also for a socket that does not
     */
    public boolean isStarted() {
        return started;
    }

    private void take() {
        int size = call.applyAsInt(count);
        if (size < 0) {
            error = size;
            done = true;
        } else {
            count += size;
            done = peek || count == length;
        }
        startNanos = System.nanoTime();
    }

    private void receive() {
        if (!started && socket.canRead(firstLength)) {
            started = true;
            take();
        }
        while (started && !done) {
            if (socket.isReceiveOver()) {
                done = true;
            } else if (socket.available() > 0) {
                take();
            } else {
                return;
            }
        }
    }

    /**
     * Ends the wait, which is an error unless some of the data was taken.
     */
    private void end(int errno) {
        if (!started) {
            error = -errno;
        }
        done = true;
    }

    @Override
    public void onSignal(SignalTask task) {
        super.onSignal(task);

        receive();
        if (!done && (started || task.interruptsCall(socket.getReceiveTimeout() > 0))) {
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
    public boolean canDispatch() {
        receive();
        if (done) {
            return true;
        }
        if (socket.available() != available) {
            available = socket.available();
            startNanos = System.nanoTime();
        }
        long timeout = socket.getReceiveTimeout();
        if (timeout > 0 && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos) >= timeout) {
            end(UnixEmulator.EAGAIN);
            return true;
        }
        Thread.yield();
        return false;
    }

    /**
     * Waits where no other thread of the guest runs, until {@link #canDispatch()} has more to do.
     */
    public void waitInJava() {
        socket.waitForInput(started ? 1 : firstLength);
    }

    /**
     * @return what the call returns, once this can be dispatched
     */
    @Override
    public int getResult() {
        return onEnd.applyAsInt(error == 0 ? count : error);
    }

}
