package com.github.unidbg.linux.thread;

import com.github.unidbg.Emulator;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.signal.SignalTask;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import java.util.function.IntFunction;

/**
 * Sends the messages of sendmmsg, each of which may have to wait. The first that fails ends that, and its error is told only
 * when no message was sent.
 */
public class SendMessagesWaiter extends AndroidWaiter {

    public interface Listener {
        void onSent(int index, int size);
    }

    private final IntFunction<WriteWaiter> messages;
    private final Listener listener;
    private final int maxCount;

    /**
     * @param messages gives what sends the message with the index
     */
    public SendMessagesWaiter(IntFunction<WriteWaiter> messages, Listener listener, int maxCount) {
        this.messages = messages;
        this.listener = listener;
        this.maxCount = maxCount;
    }

    private WriteWaiter current;
    private int count;
    private int error;

    @Override
    public void onSignal(SignalTask task) {
        super.onSignal(task);

        if (current != null) {
            current.onSignal(task);
        }
    }

    @Override
    public boolean canDispatch() {
        while (error == 0 && count < maxCount) {
            if (current == null) {
                current = messages.apply(count);
            }
            if (!current.canDispatch()) {
                return false;
            }
            int sent = current.getResult();
            current = null;
            if (sent < 0) {
                error = sent;
            } else {
                listener.onSent(count++, sent);
            }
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
