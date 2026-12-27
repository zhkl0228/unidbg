package com.github.unidbg.linux;

import org.junit.Test;

import java.io.IOException;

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

}
