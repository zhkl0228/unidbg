package com.github.unidbg.arm.backend;

/**
 * A read or write hook that is added for a range that begins below the bytes it is for, as it is to see the accesses that begin before
 * these and reach them. A hardware watchpoint, which stops those anyway, is only for the bytes then.
 */
public interface OverlapHook {

    /**
     * @return the first of the bytes, which go on until the end of the range
     */
    long getWatchedBegin();

}
