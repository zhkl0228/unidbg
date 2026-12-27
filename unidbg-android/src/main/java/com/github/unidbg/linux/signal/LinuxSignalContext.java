package com.github.unidbg.linux.signal;

import com.github.unidbg.Emulator;
import com.github.unidbg.signal.AlternateStack;
import com.github.unidbg.signal.SignalContext;
import com.github.unidbg.thread.Task;
import com.sun.jna.Pointer;

/**
 * What the struct ucontext of 32-bit and of 64-bit code have in common.
 */
abstract class LinuxSignalContext extends SignalContext {

    private final Signals signals;

    LinuxSignalContext(Emulator<?> emulator, int registersSize, Signals signals) {
        super(emulator, registersSize);
        this.signals = signals;
    }

    /**
     * @return the offset of the set of the signals that the thread blocks after the handler
     */
    abstract int getMaskOffset();

    final void fillThread(Pointer context, long mask, AlternateStack stack) {
        signals.writeStack(getStack(context), stack, 0);
        context.setLong(getMaskOffset(), mask);
    }

    private Pointer getStack(Pointer context) {
        return context.share(emulator.getPointerSize() * 2L); // behind uc_flags and uc_link
    }

    @Override
    protected final void restoreThread(Pointer context, Task thread) {
        signals.setMask(thread, context.getLong(getMaskOffset()));
        emulator.getThreadDispatcher().getSignalOps(thread).setAlternateStack(signals.readStack(getStack(context)));
    }

}
