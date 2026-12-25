package com.github.unidbg.linux.thread;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.linux.file.LimitedFileIO;
import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.unix.UnixEmulator;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.util.Arrays;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.IntConsumer;

/**
 * Writes to a pipe or a connection as there is space for it, until all of the data is written. An error, a signal or the
 * time that a socket has for it ends that before, and is told only when nothing was written.
 */
public class WriteWaiter extends AndroidWaiter {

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
    }

    private void write() {
        if (done || noSpace && !file.canWrite()) {
            return;
        }
        if (count > 0 && !file.raisesSignal(count) && (file.getPollEvents() & AndroidFileIO.POLLERR) != 0) {
            end(0); // the next call gets the error
            return;
        }
        int written = call.write(data, !blocksInJava);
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
        if (!done && (count > 0 || file.getSendTimeout() > 0 || !isRestart(task))) {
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
    public int getResult() {
        return count > 0 ? count : error;
    }

    @Override
    public void onContinueRun(Emulator<?> emulator) {
        super.onContinueRun(emulator);

        emulator.getBackend().reg_write(emulator.is32Bit() ? ArmConst.UC_ARM_REG_R0 : Arm64Const.UC_ARM64_REG_X0, getResult());
        AndroidSyscallHandler.returnErrno(emulator);
    }

}
