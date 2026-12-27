package com.github.unidbg.linux.thread;

import com.github.unidbg.thread.ThreadTask;
import com.sun.jna.Pointer;

public abstract class AndroidThread extends ThreadTask {

    private Pointer tidptr;

    /**
     * @param tidptr gets 0 when the thread ends, null for none
     */
    protected AndroidThread(int tid, long until, Pointer tidptr) {
        super(tid, until);
        this.tidptr = tidptr;
    }

    public final void set_tid_address(Pointer tidptr) {
        this.tidptr = tidptr;
    }

    @Override
    public void setExitStatus(int status) {
        super.setExitStatus(status);
        if (tidptr != null) {
            tidptr.setInt(0, 0);
        }
    }

}
