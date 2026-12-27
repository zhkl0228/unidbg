package com.github.unidbg.linux;

import org.junit.Test;

import java.io.IOException;

/**
 * The operations of futex. The functions are in src/test/native/android/futexes.c, the numbers are what they return on Linux.
 */
public class FutexTest extends NativeLibraryTest {

    public FutexTest() {
        super("futexes");
    }

    @Test
    public void waking() throws IOException {
        check(11111, "waking");
    }

    @Test
    public void bits() throws IOException {
        check(111, "bits");
    }

    @Test
    public void requeue() throws IOException {
        check(1111, "requeue");
    }

    @Test
    public void wakeWithOperation() throws IOException {
        check(111, "wake_with_operation");
    }

    @Test
    public void withOwner() throws IOException {
        check(111111111, "with_owner");
    }

}
