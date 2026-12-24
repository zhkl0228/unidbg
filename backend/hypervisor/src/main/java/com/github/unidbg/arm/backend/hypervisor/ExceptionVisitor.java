package com.github.unidbg.arm.backend.hypervisor;

/**
 * Waits for the next step exception or breakpoint of a run.
 */
abstract class ExceptionVisitor {

    /**
     * @return whether the exception was only for it.
     */
    abstract boolean onException(Hypervisor hypervisor, int ec, long address);

    /**
     * Takes back what it did, for other runs to start while the one it waits in is suspended.
     */
    abstract void suspend();

    /**
     * Does it again and waits, unless a hook or a breakpoint that is gone meanwhile was what it waited for.
     *
     * @return whether the run has to step for it.
     */
    abstract boolean resume();

}
