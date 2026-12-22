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

    void handleMemoryReadFailed(long vaddr, int size);
    void handleMemoryWriteFailed(long vaddr, int size);

}
