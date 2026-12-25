package com.github.unidbg.ios.signal;

import com.github.unidbg.Emulator;
import com.sun.jna.Pointer;

/**
 * What a signal does.
 */
public final class SigAction {

    private static final int SA_RESTART = 0x0002; /* restart system on signal return */
    private static final int SA_SIGINFO = 0x0040; /* signal handler with SA_SIGINFO args */

    private static final int SIG_DFL = 0;
    private static final int SIG_IGN = 1;

    private final long handler;
    private final int mask;
    private final int flags;

    /**
     * @param act struct __sigaction, which the library makes of the struct sigaction of the guest. It has sa_tramp in front
     * of the mask: the function that the kernel starts for a signal, which calls the handler
     */
    public SigAction(Emulator<?> emulator, Pointer act) {
        this.handler = emulator.is64Bit() ? act.getLong(0) : act.getInt(0) & 0xffffffffL;
        this.mask = act.getInt(emulator.getPointerSize() * 2L);
        this.flags = act.getInt(emulator.getPointerSize() * 2L + 4);
    }

    /**
     * @param oldact struct sigaction, without sa_tramp
     */
    public void write(Emulator<?> emulator, Pointer oldact) {
        if (emulator.is64Bit()) {
            oldact.setLong(0, handler);
        } else {
            oldact.setInt(0, (int) handler);
        }
        oldact.setInt(emulator.getPointerSize(), mask);
        oldact.setInt(emulator.getPointerSize() + 4L, flags);
    }

    public long getHandler() {
        return handler;
    }

    public int getMask() {
        return mask;
    }

    public boolean hasHandler() {
        return handler != SIG_DFL && handler != SIG_IGN;
    }

    public boolean isIgnored() {
        return handler == SIG_IGN;
    }

    /**
     * @return whether a call that waits when the signal comes fails with EINTR, else it goes on waiting
     */
    public boolean interruptsCall() {
        return (flags & SA_RESTART) == 0;
    }

    public boolean needSigInfo() {
        return (flags & SA_SIGINFO) != 0;
    }

    @Override
    public String toString() {
        return "SigAction handler=0x" + Long.toHexString(handler) + ", mask=0x" + Integer.toHexString(mask) + ", flags=0x" + Integer.toHexString(flags);
    }

}
