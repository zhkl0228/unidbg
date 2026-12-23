package com.github.unidbg.mcp;

/**
 * The debugger paused in its loop, as MCP tools see it: they run on its thread, between the commands it reads from
 * the console.
 */
public interface DebuggerLoop {

    /**
     * Whether it is paused between runs, of the custom tools or out of any emulation, rather than in the code at a
     * breakpoint or a step: there is no code to resume or step.
     */
    boolean isBetweenRuns();

    /**
     * Sets a temporary breakpoint at the instruction after the current one, which steps over a call; false when that
     * address is not known.
     */
    boolean stepOver();

    void stepInto(int count);

    void stepToNextBlock();

    void stepUntilMnemonic(String mnemonic);

    /**
     * Runs the target through the custom tools: the tool name first, then its arguments. Throws when paused in the
     * code, where there is no run to start.
     */
    void runTool(String[] args) throws Exception;

}
