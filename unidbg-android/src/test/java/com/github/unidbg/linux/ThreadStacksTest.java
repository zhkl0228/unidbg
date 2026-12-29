package com.github.unidbg.linux;

import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.thread.ThreadDispatcher;
import org.junit.Test;

import java.io.IOException;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertEquals;

/**
 * Threads run on the stacks that the C library gives them, however many there are.
 */
public class ThreadStacksTest extends NativeLibraryTest {

    public ThreadStacksTest() {
        super("thread_stacks");
    }

    @Test
    public void ownStack() throws IOException {
        check(1111111, "own_stack");
    }

    @Test
    public void many() throws IOException {
        check(60, "many");
    }

    @Test
    public void detached() throws IOException {
        check(60, "detached");
    }

    @Test
    public void oneAfterAnother() throws IOException {
        check(300, "one_after_another");
    }

    @Test
    public void cloned() throws IOException {
        check(11, "cloned");
        check(11, "raw_cloned");
    }

    /** Also when no thread is left. */
    @Test
    public void runThreads() {
        try (AndroidApp app = builder("thread_stacks", "arm64-v8a", new Unicorn2Factory(false)).open()) {
            app.load();
            assertEquals(60, app.call("detached").intValue());
            ThreadDispatcher dispatcher = app.getEmulator().getThreadDispatcher();
            for (int i = 0; i < 3; i++) {
                dispatcher.runThreads(100, TimeUnit.MILLISECONDS);
            }
            assertEquals(0, dispatcher.getTaskCount());
        }
    }

}
