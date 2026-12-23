package com.github.unidbg.arm.backend.dynarmic;

public interface DynarmicCallback {

    void callSVC(long pc, int swi);

    /**
     * 返回<code>false</code>表示未处理的指令
     */
    boolean handleInterpreterFallback(long pc, int num_instructions);

    /**
     * @return <code>true</code> for a soft breakpoint at pc: the native code runs the instruction under it next, by a
     * step, and then calls {@link #breakPointStepped()}
     */
    boolean handleExceptionRaised(long pc, int exception);

    /**
     * The instruction under the soft breakpoint {@link #handleExceptionRaised(long, int)} reported ran, or the run
     * stopped before it: puts the breakpoint back.
     */
    void breakPointStepped();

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
     * The first count records of the step ring {@link Dynarmic#set_step_ring} installed: the steps run since the last
     * call, of code the code hooks cover. Called when the ring is full, before any other callback the run goes on after,
     * and when the run ends.
     */
    void onSteps(int count);

    void handleMemoryReadFailed(long vaddr, int size);
    void handleMemoryWriteFailed(long vaddr, int size);

}
