package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * Pipes with a name in the file system.
 */
public class FifosTest extends AbstractNativeTest {

    public FifosTest() {
        super("libfifos.dylib");
    }

    @Test
    public void file() throws IOException {
        check("file_of_fifo");
    }

    @Test
    public void withoutWaiting() throws IOException {
        check("without_waiting", "several_ends", "sizes");
    }

    @Test
    public void withThreads() throws IOException {
        check("with_threads", "interrupted");
    }

    @Test
    public void events() throws IOException {
        check("events");
    }

}
