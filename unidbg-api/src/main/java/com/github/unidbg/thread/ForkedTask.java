package com.github.unidbg.thread;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Emulator;

/**
 * The main thread of a child, which goes on where the thread of the parent has called fork.
 */
public final class ForkedTask extends MainTask {

    private final Task forking;

    /**
     * @param forking the thread that has called fork, whose thread local variables the child has
     */
    ForkedTask(int pid, long until, Task forking) {
        super(pid, until);
        this.forking = forking;
    }

    private boolean finished;
    private int exitStatus;

    /**
     * Ends the thread, and with it the process unless that has others.
     */
    public void setExitStatus(int status) {
        this.exitStatus = status;
        this.finished = true;
    }

    int getExitStatus() {
        return exitStatus;
    }

    @Override
    public boolean isFinish() {
        return finished;
    }

    @Override
    public boolean setErrno(Emulator<?> emulator, int errno) {
        return forking.setErrno(emulator, errno);
    }

    @Override
    protected Number run(AbstractEmulator<?> emulator) {
        throw new IllegalStateException("It has the registers of its parent from the start");
    }

    @Override
    public long getAddress() {
        throw new UnsupportedOperationException();
    }

    @Override
    public String toThreadString() {
        return "ForkedTask pid=" + id;
    }

}
