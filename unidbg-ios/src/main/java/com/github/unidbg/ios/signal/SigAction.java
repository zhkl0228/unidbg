package com.github.unidbg.ios.signal;

import com.github.unidbg.Emulator;
import com.github.unidbg.signal.SignalAction;
import com.sun.jna.Pointer;

/**
 * What a signal does.
 */
public final class SigAction implements SignalAction {

    private static final int SA_ONSTACK = 0x0001; /* take signal on signal stack */
    private static final int SA_RESTART = 0x0002; /* restart system on signal return */
    private static final int SA_RESETHAND = 0x0004; /* reset to SIG_DFL when taking signal */
    private static final int SA_NODEFER = 0x0010; /* don't mask the signal we're delivering */
    private static final int SA_NOCLDWAIT = 0x0020; /* don't keep zombies around */
    private static final int SA_SIGINFO = 0x0040; /* signal handler with SA_SIGINFO args */
    /** Has the kernel check who calls sigreturn. libsystem_platform sets it since iOS 11, and no caller of sigaction sees it. */
    private static final int SA_VALIDATE_SIGRETURN_FROM_SIGTRAMP = 0x0400;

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
        this.flags = act.getInt(emulator.getPointerSize() * 2L + 4) & ~SA_VALIDATE_SIGRETURN_FROM_SIGTRAMP;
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

    private SigAction(int mask, int flags) {
        this.handler = SIG_DFL;
        this.mask = mask;
        this.flags = flags;
    }

    /**
     * @return whether the default action is back once the handler was called
     */
    boolean isForOnce() {
        return (flags & SA_RESETHAND) != 0;
    }

    SigAction toDefault() {
        return new SigAction(mask, flags & ~(SA_RESETHAND | SA_NODEFER | SA_SIGINFO));
    }

    long getHandler() {
        return handler;
    }

    /**
     * @return the signals that are blocked while the handler runs, on top of those of the thread
     */
    long getHandlerMask(int signum) {
        long set = mask & 0xffffffffL;
        return (flags & SA_NODEFER) != 0 ? set : set | Signals.bit(signum);
    }

    @Override
    public boolean hasHandler() {
        return handler != SIG_DFL && handler != SIG_IGN;
    }

    @Override
    public boolean isIgnored() {
        return handler == SIG_IGN;
    }

    /**
     * @return whether a call that waits when the signal comes fails with EINTR, else it goes on waiting
     */
    public boolean interruptsCall() {
        return (flags & SA_RESTART) == 0;
    }

    /**
     * @return for SIGCHLD whether the process does not want to wait for its children
     */
    public boolean leavesNoChildren() {
        return isIgnored() || (flags & SA_NOCLDWAIT) != 0;
    }

    boolean runsOnAlternateStack() {
        return (flags & SA_ONSTACK) != 0;
    }

    public boolean needSigInfo() {
        return (flags & SA_SIGINFO) != 0;
    }

    @Override
    public String toString() {
        return "SigAction handler=0x" + Long.toHexString(handler) + ", mask=0x" + Integer.toHexString(mask) + ", flags=0x" + Integer.toHexString(flags);
    }

}
