package com.github.unidbg.unix.thread;

import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.LimitedFileIO;

import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.IntConsumer;

/**
 * Writes to a pipe or a connection as there is space for it, until all of the data is written. An error, a signal or the
 * time that a socket has for it ends that before, and is told only when nothing was written, but see
 * {@link #setErrorFirst()}.
 */
public class WriteWaiter extends CallWaiter {

    public interface Call {
        /**
         * @param dontWait true to write only what there is space for
         * @return the number of bytes written, or a negative errno
         */
        int write(byte[] data, boolean dontWait);
    }

    private final LimitedFileIO file;
    private final Call call;
    private byte[] data;
    private final long startNanos = System.nanoTime();

    public WriteWaiter(LimitedFileIO file, byte[] data, Call call) {
        this.file = file;
        this.data = data;
        this.call = call;
    }

    private boolean dontWait;
    private boolean blocksInJava;
    private BooleanSupplier raiseSignal;
    private IntConsumer onEnd;

    public void setDontWait() {
        this.dontWait = true;
    }

    /**
     * Has the call wait in Java where no other thread of the guest runs.
     */
    public void setBlocksInJava() {
        this.blocksInJava = true;
    }

    private boolean errorFirst;

    /**
     * Has the call tell an error, other than that a signal or the time ended it, also when some of the data was written: on
     * Darwin.
     */
    public void setErrorFirst() {
        this.errorFirst = true;
    }

    /**
     * @param raiseSignal sends the thread a SIGPIPE when the other end is closed, and tells whether a handler is to run
     */
    public void setRaiseSignal(BooleanSupplier raiseSignal) {
        this.raiseSignal = raiseSignal;
    }

    /**
     * @param onEnd gets what the call returns
     */
    public void setOnEnd(IntConsumer onEnd) {
        this.onEnd = onEnd;
    }

    private IntConsumer onCount;

    /**
     * Has the call return only whether it failed.
     *
     * @param onCount gets how much was written, also when the call fails
     */
    public void setOnCount(IntConsumer onCount) {
        this.onCount = onCount;
    }

    private int count;
    private int error;
    private boolean noSpace;
    private boolean done;
    private boolean closed;

    private void end(int error) {
        this.error = error;
        this.done = true;
        this.closed = error == -UnixEmulator.EPIPE;
        if (onEnd != null) {
            onEnd.accept(getResult());
        }
        if (onCount != null) {
            onCount.accept(count);
        }
    }

    private void write() {
        if (done || noSpace && !file.canWrite()) {
            return;
        }
        if (count > 0 && !file.raisesSignal(count) && (file.getPollEvents() & NewFileIO.POLLERR) != 0) {
            file.takeErrorOfWait();
            end(0); // without the error, which the next call gets when it is still there
            return;
        }
        int written = call.write(data, !blocksInJava);
        int errorOfWait = written == -UnixEmulator.EPIPE && noSpace ? file.takeErrorOfWait() : 0;
        if (errorOfWait != 0) {
            end(-errorOfWait);
            closed = false; // which gives no signal
            return;
        }
        if (written >= 0) {
            count += written;
            data = Arrays.copyOfRange(data, written, data.length);
            noSpace = data.length > 0;
        } else {
            noSpace = written == -UnixEmulator.EAGAIN;
            if (!noSpace) {
                end(written);
                return;
            }
        }
        if (!noSpace || dontWait || blocksInJava) {
            end(noSpace ? -UnixEmulator.EAGAIN : 0);
        }
    }

    @Override
    public void onSignal(SignalTask task) {
        super.onSignal(task);

        write();
        if (!done && (count > 0 || task.interruptsCall(file.getSendTimeout() > 0))) {
            end(-UnixEmulator.EINTR);
        }
    }

    @Override
    public void interrupt() {
        write();
        if (!done) {
            end(-UnixEmulator.EINTR);
        }
    }

    /**
     * @return false also when the handler of a SIGPIPE is to run, which it does before the call returns
     */
    @Override
    public boolean canDispatch() {
        write();
        if (!done && file.getSendTimeout() > 0 && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos) >= file.getSendTimeout()) {
            end(-UnixEmulator.EAGAIN);
        }
        if (!done) {
            Thread.yield();
            return false;
        }
        if (closed && raiseSignal != null && file.raisesSignal(count)) {
            closed = false;
            return !raiseSignal.getAsBoolean();
        }
        return true;
    }

    /**
     * @return what the call returns, once this can be dispatched
     */
    @Override
    public int getResult() {
        if (onCount != null) {
            return error;
        }
        boolean ended = error == 0 || error == -UnixEmulator.EINTR || error == -UnixEmulator.EAGAIN;
        return count > 0 && (ended || !errorFirst) ? count : error;
    }

}
