package com.github.unidbg.linux;

import org.junit.Test;

import java.io.IOException;

/**
 * What a child does with ptrace to a thread of its parent. The functions are in src/test/native/android/thread_tracing.c, the numbers
 * are what they return on Linux.
 */
public class ThreadTracingTest extends NativeLibraryTest {

    public ThreadTracingTest() {
        super("thread_tracing");
    }

    @Test
    public void stopThread() throws IOException {
        check64(1111111, "stop_thread");
    }

    @Test
    public void redirectThread() throws IOException {
        check64(11111, "redirect_thread");
    }

    @Test
    public void failToTrace() throws IOException {
        check64(1111, "fail_to_trace");
    }

    @Test
    public void hardwareBreakpoint() throws IOException {
        check64(1111111, "hardware_breakpoint");
    }

    @Test
    public void watchpoint() throws IOException {
        check64(111111, "watchpoint");
    }

}
