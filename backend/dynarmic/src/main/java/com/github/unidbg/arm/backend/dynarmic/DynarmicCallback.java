package com.github.unidbg.arm.backend.dynarmic;

public interface DynarmicCallback {

    void callSVC(long pc, int swi);

    /**
     * @return <code>true</code> for a soft breakpoint at pc: the native code runs the instruction under it next, by a
     * step, and then calls {@link #breakPointStepped()}
     */
    boolean handleExceptionRaised(long pc, int exception);

    /**
     * 64-bit code reads an ID register, which is undefined for it: the pc is at the instruction, and the run goes on at
     * the pc that this leaves.
     */
    void undefinedInstruction();

    /**
     * The instruction under the soft breakpoint {@link #handleExceptionRaised(long, int)} reported ran, or the run
     * stopped before it: puts the breakpoint back.
     */
    void breakPointStepped();

    /**
     * Lifts the soft breakpoint at pc, if any, without a hit: its BKPT ran where its IT block skips the instruction
     * under it, which unicorn calls no hook for.
     *
     * @return <code>true</code> when a soft breakpoint was lifted: the native code steps the instruction under it, as
     * after {@link #handleExceptionRaised(long, int)}, and then calls {@link #breakPointStepped()}
     */
    boolean liftSkippedBreakPoint(long pc);

    /**
     * Before an instruction runs by a step: one a code hook covers, or any while the debugger single-steps.
     *
     * @return <code>true</code> when a soft breakpoint at pc was lifted, for the hooks to see the instruction under it:
     * the step runs that instruction, and the native code then calls {@link #breakPointStepped()}
     */
    boolean onStep(long pc, int size);

    /**
     * Before the instruction under a soft breakpoint {@link #handleExceptionRaised(long, int)} reported runs, when a
     * code hook added while stopped there covers it: the breakpoint stopped there already, only the code hooks see it.
     */
    void hookCode(long pc, int size);

    /**
     * The first count records of the step ring {@link Dynarmic#set_step_ring(java.nio.ByteBuffer)} installed: the steps
     * of code the code hooks cover and the accesses of memory the read and write hooks cover, run since the last call.
     * Called when the ring is full, before any other callback the run goes on after, and when the run ends.
     */
    void onSteps(int count);

    /**
     * An access of memory the read or write hooks cover, as unicorn calls them: a read before it reads, a write before
     * it writes, value the value it writes. The registers are as the instruction sees them; a pc written takes effect
     * after it.
     */
    void onMemoryAccess(boolean write, long address, int size, long value);

    /**
     * An access to memory nothing maps, which stops the run there with a {@link DynarmicException}: type is an ACCESS_
     * constant of {@link Dynarmic}, value the value a write writes, 0 for a read or a fetch.
     */
    void onMemoryFailed(int type, long address, int size, long value);

}
