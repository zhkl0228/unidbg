package com.github.unidbg.signal;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.BaseTask;
import com.github.unidbg.thread.Task;
import unicorn.Arm64Const;
import unicorn.ArmConst;

/**
 * Runs the handler of a signal.
 */
public abstract class AbstractSignalTask extends BaseTask implements SignalTask {

    protected final int signum;
    private final long handler;
    private final byte[] info;
    private final AbstractSignals<?> signals;

    /**
     * @param info the siginfo of the signal, null for a handler that does not take it
     */
    protected AbstractSignalTask(int signum, long handler, byte[] info, AbstractSignals<?> signals) {
        this.signum = signum;
        this.handler = handler;
        this.info = info;
        this.signals = signals;
    }

    public final int getSignum() {
        return signum;
    }

    /**
     * @return the signals that are blocked while the handler runs, on top of those of the thread
     */
    protected abstract long getHandlerMask();

    /**
     * @param mask the one that the thread has after the handler
     */
    public final void setReturnMask(long mask) {
        this.returnMask = mask;
    }

    private UnidbgPointer stack;
    private long returnMask;

    @Override
    public final Number callHandler(AbstractEmulator<?> emulator) {
        Number ret;
        if (isContextSaved()) {
            ret = continueRun(emulator, emulator.getReturnAddress());
        } else {
            ret = runHandler(emulator);
        }
        if (ret != null && isOnStack(emulator, emulator.getContext().getStackPointer().peer)) { // it has not left by siglongjmp
            onReturn(emulator);
        }
        return ret;
    }

    @Override
    public final void onReturn(AbstractEmulator<?> emulator) {
        Task thread = emulator.get(Task.TASK_KEY);
        signals.setMask(signals.getThread(thread.getId()), returnMask);
    }

    private MemoryBlock infoBlock;
    private MemoryBlock ucontext;

    private Number runHandler(AbstractEmulator<?> emulator) {
        Backend backend = emulator.getBackend();
        if (stack == null) {
            stack = allocateStack(emulator);
        }
        if (info != null && infoBlock == null) {
            infoBlock = emulator.getMemory().malloc(info.length, true);
            infoBlock.getPointer().write(info);
        }
        UnidbgPointer sig_info = infoBlock == null ? null : infoBlock.getPointer();
        if (ucontext == null) {
            ucontext = emulator.getMemory().malloc(0x1000, true);
        }
        if (emulator.is32Bit()) {
            backend.reg_write(ArmConst.UC_ARM_REG_SP, stack.peer);
            backend.reg_write(ArmConst.UC_ARM_REG_R0, signum);
            backend.reg_write(ArmConst.UC_ARM_REG_R1, UnidbgPointer.nativeValue(sig_info)); // siginfo_t *info
            backend.reg_write(ArmConst.UC_ARM_REG_R2, UnidbgPointer.nativeValue(ucontext.getPointer()));
            backend.reg_write(ArmConst.UC_ARM_REG_LR, emulator.getReturnAddress());
        } else {
            backend.reg_write(Arm64Const.UC_ARM64_REG_SP, stack.peer);
            backend.reg_write(Arm64Const.UC_ARM64_REG_X0, signum);
            backend.reg_write(Arm64Const.UC_ARM64_REG_X1, UnidbgPointer.nativeValue(sig_info)); // siginfo_t *info
            backend.reg_write(Arm64Const.UC_ARM64_REG_X2, UnidbgPointer.nativeValue(ucontext.getPointer()));
            backend.reg_write(Arm64Const.UC_ARM64_REG_LR, emulator.getReturnAddress());
        }
        return emulator.emulate(handler, emulator.getReturnAddress());
    }

    @Override
    protected final String getStatus() {
        return "Signal: " + signum;
    }

    @Override
    public final String toThreadString() {
        return "SignalTask sa_handler=0x" + Long.toHexString(handler) + ", stack=" + stack + ", signum=" + signum;
    }

    @Override
    public final void destroy(Emulator<?> emulator) {
        super.destroy(emulator);

        if (ucontext != null) {
            ucontext.free();
            ucontext = null;
        }
        if (infoBlock != null) {
            infoBlock.free();
            infoBlock = null;
        }
    }

}
