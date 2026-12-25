package com.github.unidbg.linux.thread;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.signal.SignalTask;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.struct.TimeSpec;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.util.concurrent.TimeUnit;
import java.util.function.IntUnaryOperator;

/**
 * Receives messages for recvmmsg as they come, until there are as many as it asked for. An error, a signal or the time that
 * the socket has for each message ends that before, and is told only when no message came.
 */
public class MessagesWaiter extends AndroidWaiter {

    private final AndroidFileIO file;
    private final IntUnaryOperator receive;
    private final int maxCount;
    private final long callNanos = System.nanoTime();

    /**
     * @param receive receives the message with the index, and gives what recvmsg returns
     */
    public MessagesWaiter(AndroidFileIO file, IntUnaryOperator receive, int maxCount) {
        this.file = file;
        this.receive = receive;
        this.maxCount = maxCount;
    }

    private boolean blocksInJava;
    private boolean dontWait;
    private boolean waitForOne;
    private TimeSpec timeout;
    private long timeoutNanos;

    /**
     * Has the call wait in Java where no other thread of the guest runs.
     */
    public void setBlocksInJava() {
        this.blocksInJava = true;
    }

    public void setDontWait() {
        this.dontWait = true;
    }

    /**
     * Has the call wait for the first message only.
     */
    public void setWaitForOne() {
        this.waitForOne = true;
    }

    /**
     * @param timeout the time that the call has, which Linux looks at when a message has come. Gets what is left of it
     */
    public void setTimeout(TimeSpec timeout) {
        this.timeout = timeout;
        this.timeoutNanos = timeout.toNanos();
    }

    private int count;
    private int error;
    private boolean done;
    private long waitNanos = callNanos;

    private void end(int error) {
        this.error = error;
        this.done = true;
    }

    private void receive() {
        while (!done && count < maxCount) {
            if (count > 0 && (file.getPollEvents() & AndroidFileIO.POLLERR) != 0) {
                done = true; // the next call gets the error
                return;
            }
            if ((dontWait || !blocksInJava) && !file.canRead()) {
                if (dontWait) {
                    end(-UnixEmulator.EAGAIN);
                }
                return;
            }
            int size = receive.applyAsInt(count);
            if (size < 0) {
                end(size);
                return;
            }
            count++;
            waitNanos = System.nanoTime();
            dontWait |= waitForOne;
            if (timeout != null) {
                long left = Math.max(timeoutNanos - (waitNanos - callNanos), 0);
                timeout.setNanos(left);
                timeout.pack();
                done = left == 0;
            }
        }
        done = true;
    }

    @Override
    public void onSignal(SignalTask task) {
        super.onSignal(task);

        receive();
        if (!done && (count > 0 || file.getReceiveTimeout() > 0 || !isRestart(task))) {
            end(-UnixEmulator.EINTR);
        }
    }

    @Override
    public boolean canDispatch() {
        receive();
        if (!done && file.getReceiveTimeout() > 0 && TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - waitNanos) >= file.getReceiveTimeout()) {
            end(-UnixEmulator.EAGAIN);
        }
        if (!done) {
            Thread.yield();
        }
        return done;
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
