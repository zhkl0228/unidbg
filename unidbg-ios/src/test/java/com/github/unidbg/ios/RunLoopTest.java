package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * Run loops of CoreFoundation, which are made with Mach ports. The functions are in src/test/native/run_loops.c.
 */
public class RunLoopTest extends AbstractNativeTest {

    public RunLoopTest() {
        super("librun_loops.dylib");
        objcRuntime = true;
    }

    @Test
    public void timers() throws IOException {
        check("loop_timers", "loop_timeouts");
    }

    @Test
    public void wakeUps() throws IOException {
        check("loop_wake_ups");
    }

    @Test
    public void ports() throws IOException {
        check("loop_ports");
    }

    @Test
    public void mainQueue() throws IOException {
        check("loop_main_queue");
    }

    @Test
    public void withoutThreads() throws IOException {
        threads = false;
        check("loop_timers");
    }

}
