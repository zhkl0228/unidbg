package com.github.unidbg.linux.signal;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.signal.AbstractSignalTask;
import com.github.unidbg.signal.SigSet;
import com.github.unidbg.signal.SignalOps;
import com.github.unidbg.signal.UnixSigSet;
import com.github.unidbg.thread.Task;
import unicorn.Arm64Const;
import unicorn.ArmConst;

public class SignalTask extends AbstractSignalTask {

    private final SigAction action;
    private final long handler;
    private final byte[] info;
    private final Signals signals;

    /**
     * @param info the siginfo of the signal
     */
    SignalTask(int signum, SigAction action, byte[] info, Signals signals) {
        super(signum);
        this.action = action;
        this.handler = action.takeHandler();
        this.info = info;
        this.signals = signals;
    }

    /**
     * A call whose wait has a limit always ends.
     */
    @Override
    public boolean interruptsCall(boolean limited) {
        return limited || action.interruptsCall();
    }

    int getSignum() {
        return signum;
    }

    /**
     * For a call that has a mask of its own while it waits: the handler returns to that from before the call.
     */
    public void setReturnMask(long mask) {
        this.returnMask = mask;
    }

    private UnidbgPointer stack;
    private Long returnMask; // the mask of the thread after the handler, null for the one before it

    @Override
    public Number callHandler(SignalOps signalOps, AbstractEmulator<?> emulator) {
        Number ret;
        if (isContextSaved()) {
            ret = continueRun(emulator, emulator.getReturnAddress());
        } else {
            SigSet sigSet = signalOps.getSigMaskSet();
            long interruptedMask = sigSet == null ? 0 : sigSet.getMask();
            if (returnMask == null) {
                returnMask = interruptedMask;
            }
            signalOps.setSigMaskSet(new UnixSigSet(interruptedMask | action.getHandlerMask(signum)));
            ret = runHandler(emulator);
        }
        if (ret != null && isOnStack(emulator, emulator.getContext().getStackPointer().peer)) { // it has not left by siglongjmp
            onReturn(emulator);
        }
        return ret;
    }

    @Override
    public void onReturn(AbstractEmulator<?> emulator) {
        Task thread = emulator.get(Task.TASK_KEY);
        signals.setMask(emulator.getThreadDispatcher().getTask(thread.getId()), returnMask);
    }

    private MemoryBlock ucontext;

    private Number runHandler(AbstractEmulator<?> emulator) {
        Backend backend = emulator.getBackend();
        if (stack == null) {
            stack = allocateStack(emulator);
        }
        if (action.needSigInfo() && infoBlock == null) {
            infoBlock = emulator.getMemory().malloc(Signals.SIGINFO_SIZE, true);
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
    public String toThreadString() {
        return "SignalTask sa_handler=0x" + Long.toHexString(handler) + ", stack=" + stack + ", signum=" + signum;
    }

    private MemoryBlock infoBlock;

    @Override
    public void destroy(Emulator<?> emulator) {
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
