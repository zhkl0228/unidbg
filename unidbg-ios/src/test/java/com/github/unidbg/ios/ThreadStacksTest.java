package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * Threads with a stack, a priority and a state that the guest chose, however many there are.
 */
public class ThreadStacksTest extends AbstractNativeTest {

    public ThreadStacksTest() {
        super("libthread_stacks.dylib");
    }

    @Test
    public void ownStack() throws IOException {
        check("own_stack");
    }

    @Test
    public void frames() throws IOException {
        check("frames");
    }

    @Test
    public void many() throws IOException {
        check("many", "one_after_another");
    }

    @Test
    public void detached() throws IOException {
        check("detached");
    }

    @Test
    public void priority() throws IOException {
        check("priority");
    }

}
