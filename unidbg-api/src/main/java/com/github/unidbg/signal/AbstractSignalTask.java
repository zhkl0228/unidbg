package com.github.unidbg.signal;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.Cpsr;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.GuestFaultException;
import com.github.unidbg.arm.backend.MemoryAccessException;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.BaseTask;
import com.github.unidbg.thread.RunnableTask;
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
    private final GuestFaultException fault;
    private final AbstractSignals<?> signals;

    /**
     * @param info  the siginfo of the signal, null for a handler that does not take it
     * @param fault the reason of the signal, null for another
     */
    protected AbstractSignalTask(int signum, long handler, byte[] info, GuestFaultException fault, AbstractSignals<?> signals) {
        this.signum = signum;
        this.handler = handler;
        this.info = info;
        this.fault = fault;
        this.signals = signals;
    }

    public final int getSignum() {
        return signum;
    }

    final UnidbgPointer getHandler(Emulator<?> emulator) {
        return UnidbgPointer.pointer(emulator, handler);
    }

    /**
     * @return the signals that are blocked while the handler runs, on top of those of the thread
     */
    protected abstract long getHandlerMask();

    /**
     * @return whether the handler is to run on the stack that the thread gave with sigaltstack, if it has
     */
    protected abstract boolean runsOnAlternateStack();

    /**
     * @param mask the one that the thread has after the handler
     */
    public final void setReturnMask(long mask) {
        this.returnMask = mask;
    }

    @Override
    public final long getReturnMask() {
        return returnMask;
    }

    private UnidbgPointer stack;
    private AlternateStack alternateStack; // the one it runs on, null for that of the code it interrupts
    private long returnMask;

    @Override
    public final Number callHandler(AbstractEmulator<?> emulator) {
        if (isContextSaved()) {
            return continueRun(emulator, emulator.getReturnAddress());
        }
        try {
            prepareHandler(emulator);
        } catch (MemoryAccessException e) {
            throw new BackendException("The stack has no space for the handler of signal " + signum + ": " + stack, fault == null ? e : fault);
        }
        return emulator.emulate(handler, emulator.getReturnAddress());
    }

    @Override
    public final void onReturn(AbstractEmulator<?> emulator, RunnableTask interrupted) {
        Task thread = emulator.get(Task.TASK_KEY);
        context.restore(ucontext, interrupted);
        context.restoreThread(ucontext, signals.getThread(thread.getId()));
    }

    private UnidbgPointer ucontext;
    private SignalContext context;

    /**
     * What a function may keep below its stack pointer: 128 bytes on iOS, nothing on Android.
     */
    private static final int RED_ZONE = 128;

    /**
     * @param stack the alternate one of the thread, null without one
     * @return where the stack of the handler begins
     */
    private long chooseStack(AbstractEmulator<?> emulator, AlternateStack stack) {
        long sp = emulator.getContext().getStackPointer().peer;
        if (stack != null && (stack.contains(sp) || runsOnAlternateStack())) {
            alternateStack = stack;
        }
        return alternateStack == null || stack.contains(sp) ? sp - RED_ZONE : stack.getAddress() + stack.getSize();
    }

    /**
     * More than a handler takes: below that is another stack, which it can have jumped to.
     */
    private static final int STACK_SIZE = 0x100000;

    @Override
    public final boolean isOnStack(long sp) {
        if (stack == null) { // it has yet to run
            return false;
        }
        long end = alternateStack == null ? stack.peer - STACK_SIZE : alternateStack.getAddress();
        return sp > end && sp <= stack.peer;
    }

    private void prepareHandler(AbstractEmulator<?> emulator) {
        Backend backend = emulator.getBackend();
        Task thread = emulator.get(Task.TASK_KEY);
        AlternateStack threadStack = emulator.getThreadDispatcher().getSignalOps(thread).getAlternateStack();
        long top = chooseStack(emulator, threadStack);
        context = signals.createContext();
        // As the kernels have it: the siginfo where the stack of the handler begins, and the context behind it
        int infoSize = info == null ? 0 : info.length;
        stack = UnidbgPointer.pointer(emulator, top - infoSize - context.size() & -16L);
        UnidbgPointer sig_info = info == null ? null : stack;
        if (sig_info != null) {
            sig_info.write(info);
        }
        ucontext = stack.share(infoSize, context.size());
        ucontext.setMemory(0, context.size(), (byte) 0);
        context.save(ucontext, returnMask, threadStack, fault);
        if (emulator.is32Bit()) {
            Cpsr.getArm(backend).leaveIt(); // of the code that it interrupts
            backend.reg_write(ArmConst.UC_ARM_REG_SP, stack.peer);
            backend.reg_write(ArmConst.UC_ARM_REG_R0, signum);
            backend.reg_write(ArmConst.UC_ARM_REG_R1, UnidbgPointer.nativeValue(sig_info)); // siginfo_t *info
            backend.reg_write(ArmConst.UC_ARM_REG_R2, UnidbgPointer.nativeValue(ucontext));
            backend.reg_write(ArmConst.UC_ARM_REG_LR, emulator.getReturnAddress());
        } else {
            backend.reg_write(Arm64Const.UC_ARM64_REG_SP, stack.peer);
            backend.reg_write(Arm64Const.UC_ARM64_REG_X0, signum);
            backend.reg_write(Arm64Const.UC_ARM64_REG_X1, UnidbgPointer.nativeValue(sig_info)); // siginfo_t *info
            backend.reg_write(Arm64Const.UC_ARM64_REG_X2, UnidbgPointer.nativeValue(ucontext));
            backend.reg_write(Arm64Const.UC_ARM64_REG_LR, emulator.getReturnAddress());
        }
    }

    @Override
    protected final String getStatus() {
        return "Signal: " + signum;
    }

    @Override
    public final String toThreadString() {
        return "SignalTask sa_handler=0x" + Long.toHexString(handler) + ", stack=" + stack + ", signum=" + signum;
    }

}
