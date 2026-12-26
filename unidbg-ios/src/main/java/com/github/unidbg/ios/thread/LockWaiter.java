package com.github.unidbg.ios.thread;

import com.github.unidbg.unix.thread.CallWaiter;
import com.sun.jna.Pointer;

/**
 * Waits for an os_unfair_lock that another thread has, and takes it. A signal does not end that.
 */
public class LockWaiter extends CallWaiter {

    private final Pointer lock;
    private final int owner;

    /**
     * @param owner what the word of the lock is while the thread has it
     */
    public LockWaiter(Pointer lock, int owner) {
        this.lock = lock;
        this.owner = owner;
    }

    @Override
    public boolean canDispatch() {
        return lock.getInt(0) == 0;
    }

    @Override
    protected int getResult() {
        lock.setInt(0, owner);
        return 0;
    }

}
