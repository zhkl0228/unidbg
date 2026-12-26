package com.github.unidbg.ios.mach;

/**
 * What messages can be received from: a port, or a set of them.
 */
public interface MessageSource {

    /**
     * @return whether the process can still receive from it
     */
    boolean isActive();

    boolean hasMessage();

    /**
     * The next port of a set has its turn then.
     *
     * @return the port whose first message comes next. Only when there is one.
     */
    MachPort select();

}
