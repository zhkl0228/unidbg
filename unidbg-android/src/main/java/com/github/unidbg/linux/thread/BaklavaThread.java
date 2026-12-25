package com.github.unidbg.linux.thread;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.linux.BionicLinker;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;

/**
 * A thread of Android 16, which gets its stack and its thread local variables from pthread_create.
 */
public class BaklavaThread extends MarshmallowThread {

    private final UnidbgPointer stack;
    private final UnidbgPointer tls;

    public BaklavaThread(Emulator<?> emulator, UnidbgPointer fn, UnidbgPointer thread, Pointer tidptr, int tid, UnidbgPointer stack, UnidbgPointer tls) {
        super(emulator, fn, thread, tidptr, tid);
        this.stack = stack;
        this.tls = tls;
    }

    @Override
    protected UnidbgPointer getStack(AbstractEmulator<?> emulator) {
        return stack;
    }

    @Override
    protected UnidbgPointer startThreadLocals() {
        return tls;
    }

    @Override
    protected void exitThreadLocals() {
        threadLocals.exitThread(tls, tls);
    }

    @Override
    protected Pointer getErrno() {
        return BionicLinker.getErrno(tls);
    }

    @Override
    public String toThreadString() {
        return "BaklavaThread tid=" + id + ", fn=" + fn + ", arg=" + thread;
    }

}
