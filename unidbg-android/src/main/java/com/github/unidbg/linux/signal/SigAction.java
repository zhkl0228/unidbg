package com.github.unidbg.linux.signal;

import com.github.unidbg.Emulator;
import com.github.unidbg.pointer.UnidbgStructure;
import com.github.unidbg.signal.SignalAction;
import com.sun.jna.Pointer;

public abstract class SigAction extends UnidbgStructure implements SignalAction {

    private static final int SA_NOCLDWAIT = 0x00000002;
    private static final int SA_SIGINFO = 0x00000004;
    private static final int SA_ONSTACK = 0x08000000;
    private static final int SA_RESTART = 0x10000000;
    private static final int SA_NODEFER = 0x40000000;
    private static final int SA_RESETHAND = 0x80000000;

    private static final int SIG_DFL = 0;
    private static final int SIG_IGN = 1;

    public static SigAction create(Emulator<?> emulator, Pointer ptr) {
        if (ptr == null) {
            return null;
        }
        SigAction action;
        if (emulator.is32Bit()) {
            action = new SigAction32(ptr);
        } else {
            action = new SigAction64(ptr);
        }
        action.unpack();
        return action;
    }

    /**
     * @param action null for the default one
     */
    public void set(SigAction action) {
        copy(action);
        pack();
    }

    private void copy(SigAction action) {
        setSaHandler(action == null ? SIG_DFL : action.getSaHandler());
        setSaRestorer(action == null ? 0 : action.getSaRestorer());
        setFlags(action == null ? 0 : action.getFlags());
        setMask(action == null ? 0 : action.getMask());
    }

    /**
     * @return the same for a child of the process, which changes its own
     */
    public final SigAction copy(Emulator<?> emulator) {
        SigAction copy = emulator.is32Bit() ? new RtSigAction32(getPointer()) : new SigAction64(getPointer());
        copy.copy(this);
        return copy;
    }

    public abstract long getSaHandler();
    public abstract void setSaHandler(long sa_handler);

    public abstract long getSaRestorer();
    public abstract void setSaRestorer(long sa_restorer);

    @Override
    public boolean isIgnored() {
        return getSaHandler() == SIG_IGN;
    }

    @Override
    public boolean hasHandler() {
        return getSaHandler() != SIG_DFL && !isIgnored();
    }

    /**
     * @return the handler for a signal that comes now, with SA_RESETHAND the default action is back afterwards.
     */
    long takeHandler() {
        long handler = getSaHandler();
        if ((getFlags() & SA_RESETHAND) != 0) {
            setSaHandler(SIG_DFL);
        }
        return handler;
    }

    /**
     * @return the signals that are blocked while the handler runs, on top of those of the thread.
     */
    long getHandlerMask(int signum) {
        return (getFlags() & SA_NODEFER) != 0 ? getMask() : getMask() | Signals.bit(signum);
    }

    public boolean needSigInfo() {
        return (getFlags() & SA_SIGINFO) != 0;
    }

    /**
     * @return whether nobody has to wait for the children that end, for the action of SIGCHLD
     */
    public boolean leavesNoChildren() {
        return isIgnored() || (getFlags() & SA_NOCLDWAIT) != 0;
    }

    /**
     * @return whether a call that waits when the signal comes fails with EINTR, else it goes on waiting
     */
    public boolean interruptsCall() {
        return (getFlags() & SA_RESTART) == 0;
    }

    boolean runsOnAlternateStack() {
        return (getFlags() & SA_ONSTACK) != 0;
    }

    public abstract long getMask();

    public abstract void setMask(long mask);

    public abstract int getFlags();

    public abstract void setFlags(int flags);

    public SigAction(Pointer p) {
        super(p);
    }

}
