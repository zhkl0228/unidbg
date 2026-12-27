package com.github.unidbg.linux;

import org.junit.Test;

import java.io.IOException;

/**
 * Pipes with a name in the file system.
 */
public class FifosTest extends NativeLibraryTest {

    public FifosTest() {
        super("fifos");
    }

    @Test
    public void file() throws IOException {
        check(0, "file_of_fifo");
    }

    @Test
    public void withoutWaiting() throws IOException {
        check(0, "without_waiting");
    }

    @Test
    public void severalEnds() throws IOException {
        check(0, "several_ends");
    }

    @Test
    public void withThreads() throws IOException {
        check(0, "with_threads");
    }

    @Test
    public void interrupted() throws IOException {
        check(0, "interrupted");
    }

    @Test
    public void events() throws IOException {
        check(0, "events");
    }

}
