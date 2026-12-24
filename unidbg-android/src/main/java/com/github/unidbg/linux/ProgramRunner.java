package com.github.unidbg.linux;

import com.github.unidbg.Emulator;

import java.io.IOException;

/**
 * Does in Java what the programs do that the guest starts with popen, system, or vfork and execve.
 *
 * @see AndroidSyscallHandler#setProgramRunner(ProgramRunner)
 */
public interface ProgramRunner {

    /**
     * There is no such program, or no such command for the shell: popen and system give the exit status 127.
     */
    int NOT_FOUND = -1;

    /**
     * Runs a program to its end, before the guest goes on.
     *
     * @return the exit status, or {@link #NOT_FOUND}
     */
    int run(Emulator<?> emulator, Program program) throws IOException;

}
