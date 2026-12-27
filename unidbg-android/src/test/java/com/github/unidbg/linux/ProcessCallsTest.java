package com.github.unidbg.linux;

import org.junit.Test;

import java.io.IOException;

/**
 * What a process asks the kernel about itself and what it does with its memory. The functions are in
 * src/test/native/android/process_calls.c, the numbers are what they return on Linux.
 */
public class ProcessCallsTest extends NativeLibraryTest {

    public ProcessCallsTest() {
        super("process_calls");
    }

    @Test
    public void userIds() throws IOException {
        check(11111, "user_ids");
    }

    @Test
    public void groupIds() throws IOException {
        check(111111, "group_ids");
    }

    @Test
    public void stopBeingRoot() throws IOException {
        check(1111, "stop_being_root");
    }

    @Test
    public void sessions() throws IOException {
        check(111111, "sessions");
    }

    @Test
    public void limits() throws IOException {
        check(1111111, "limits");
    }

    @Test
    public void usage() throws IOException {
        check(11111, "usage");
    }

    @Test
    public void clocks() throws IOException {
        check(1111, "clocks");
    }

    @Test
    public void scheduling() throws IOException {
        check(111111, "scheduling");
    }

    @Test
    public void niceValues() throws IOException {
        check(1111, "nice_values");
    }

    @Test
    public void residentMemory() throws IOException {
        check(111111, "resident_memory");
    }

    @Test
    public void memoryAdvice() throws IOException {
        check(1111, "memory_advice");
    }

    @Test
    public void processMemory() throws IOException {
        check(1111111, "process_memory");
    }

    @Test
    public void kernelNames() throws IOException {
        check(1111, "kernel_names");
    }

    @Test
    public void systemInformation() throws IOException {
        check(11, "system_information");
    }

    @Test
    public void processOptions() throws IOException {
        check(11111111, "process_options");
    }

    @Test
    public void movingMemory() throws IOException {
        check(111111, "moving_memory");
    }

    @Test
    public void mainThread() throws IOException {
        check(11111, "main_thread");
    }

    @Test
    public void badAddresses() throws IOException {
        check(11111, "bad_addresses");
    }

}
