package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * What the kernel tells of the memory and the time that the process, its threads and the whole system take. The functions are in
 * src/test/native/task_info.c.
 */
public class TaskInfoTest extends AbstractNativeTest {

    public TaskInfoTest() {
        super("libtask_info.dylib");
    }

    @Test
    public void memory() throws IOException {
        check("info_of_host", "info_of_system_memory", "info_of_memory");
    }

    @Test
    public void process() throws IOException {
        check("info_of_task", "info_of_times", "info_of_images");
    }

    @Test
    public void threads() throws IOException {
        check("info_of_threads", "info_of_queues", "suspended_threads", "states_of_threads");
    }

    @Test
    public void debugRegisters() throws IOException {
        check("hardware_breakpoint", "watchpoint");
    }

}
