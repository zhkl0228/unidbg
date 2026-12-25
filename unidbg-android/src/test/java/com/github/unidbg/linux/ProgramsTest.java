package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import org.junit.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Children and the programs they start. The functions are in src/test/native/android/programs.c, the numbers are what they
 * return on Linux.
 */
public class ProgramsTest extends NativeLibraryTest {

    public ProgramsTest() {
        super("programs");
    }

    @Override
    protected void configure(AndroidEmulator emulator) {
        ((AndroidSyscallHandler) emulator.getSyscallHandler()).setProgramRunner(ProgramsTest::run);
    }

    private static int run(Emulator<?> emulator, Program program) throws IOException {
        if (!"/system/bin/sh".equals(program.getPath())) {
            return ProgramRunner.NOT_FOUND;
        }
        switch (program.getCommand()) {
            case "echo hello; exit 3":
                program.getOutput().write("hello\n".getBytes(StandardCharsets.UTF_8));
                return 3;
            case "echo world; exit 4":
                program.getOutput().write("world\n".getBytes(StandardCharsets.UTF_8));
                return 4;
            case "exit 5":
                return 5;
            case "echo $NAME; echo wrong 1>&2; exit 6":
                String variable = program.getEnv().get(0);
                program.getOutput().write((variable.substring(variable.indexOf('=') + 1) + "\n").getBytes(StandardCharsets.UTF_8));
                program.getError().write("wrong\n".getBytes(StandardCharsets.UTF_8));
                return 6;
        }
        return ProgramRunner.NOT_FOUND;
    }

    @Test
    public void readProgram() throws IOException {
        check(111, "read_program");
    }

    @Test
    public void runProgram() throws IOException {
        check(11, "run_program");
    }

    @Test
    public void twoPrograms() throws IOException {
        check(1111, "two_programs");
    }

    @Test
    public void startProgram() throws IOException {
        check(1111, "start_program");
    }

    @Test
    public void leaveChild() throws IOException {
        check(111111, "leave_child");
    }

    @Test
    public void signalParent() throws IOException {
        check(111, "signal_parent");
    }

    @Test
    public void noProgram() throws IOException {
        check(11, "no_program");
    }

    @Test
    public void forkProgram() throws IOException {
        check(111, "fork_program");
    }

    @Test
    public void waitInfo() throws IOException {
        check(111111, "wait_info");
    }

    @Test
    public void waitErrors() throws IOException {
        check(111111, "wait_errors");
    }

    @Test
    public void readChild() throws IOException {
        check(11111, "read_child");
    }
}
