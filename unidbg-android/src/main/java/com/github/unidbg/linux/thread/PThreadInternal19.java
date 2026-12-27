package com.github.unidbg.linux.thread;

import com.sun.jna.Pointer;

import java.util.Arrays;
import java.util.List;

/**
 * That of Android 4.4, which has the attributes of the thread before its id.
 */
public class PThreadInternal19 extends PThreadInternal {

    /** What the C library takes the main thread to have. */
    private static final int MAIN_STACK_SIZE = 128 * 1024;

    public int next;
    public int prev;
    public int flags;
    public int stack_base;
    public int stack_size;
    public int guard_size;
    public int sched_policy;
    public int sched_priority;

    public PThreadInternal19(Pointer p) {
        super(p);
        unpack();
    }

    /**
     * For the main thread.
     *
     * @param stackTop the end of its stack
     */
    public PThreadInternal19(Pointer p, int tid, long stackTop, int pageSize) {
        this(p);
        this.flags = 0;
        this.stack_base = (int) (stackTop - MAIN_STACK_SIZE);
        this.stack_size = MAIN_STACK_SIZE;
        this.guard_size = pageSize;
        this.tid = tid;
    }

    @Override
    protected List<String> getFieldOrder() {
        return Arrays.asList("next", "prev", "flags", "stack_base", "stack_size", "guard_size", "sched_policy", "sched_priority", "tid");
    }

}
