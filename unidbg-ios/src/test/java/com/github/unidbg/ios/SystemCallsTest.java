package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * System calls that few programs make. The functions are in src/test/native/system_calls.c.
 */
public class SystemCallsTest extends AbstractNativeTest {

    public SystemCallsTest() {
        super("libsystem_calls.dylib");
    }

    @Test
    public void processIds() throws IOException {
        check("process_ids");
    }

    @Test
    public void users() throws IOException {
        check("users");
    }

    @Test
    public void groups() throws IOException {
        check("groups");
    }

    @Test
    public void priorities() throws IOException {
        check("priorities");
        check("root_priorities");
    }

    @Test
    public void limits() throws IOException {
        check("limits");
    }

    @Test
    public void memoryCalls() throws IOException {
        check("memory_calls", "purgable_memory");
    }

    @Test
    public void otherProcesses() throws IOException {
        check("no_processes", "other_programs");
    }

    @Test
    public void intervalTimer() throws IOException {
        check("interval_timer");
    }

    @Test
    public void sentFiles() throws IOException {
        check("sent_files");
    }

    @Test
    public void namedSemaphores() throws IOException {
        check("named_semaphores");
    }

    @Test
    public void asynchronousFiles() throws IOException {
        check("asynchronous_files");
    }

    @Test
    public void fileCalls() throws IOException {
        check("file_calls", "newer_file_calls");
    }

    @Test
    public void machTraps() throws IOException {
        check("mach_traps", "own_task");
    }

    @Test
    public void shortWaits() throws IOException {
        check("short_waits");
    }

    @Test
    public void descriptorsWithoutFiles() throws IOException {
        check("descriptors_without_files");
    }

    /** Those that the kernel does not have, and those with a pointer to no memory. */
    @Test
    public void wrongCalls() throws IOException {
        check("wrong_calls");
    }

    @Test
    public void cancelledThreads() throws IOException {
        check("cancelled_threads");
    }

}
