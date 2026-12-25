package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * Sockets for AF_UNIX with a path. The functions are in src/test/native/local_socket.c.
 */
public class LocalSocketTest extends AbstractNativeTest {

    public LocalSocketTest() {
        super("liblocal_socket.dylib");
    }

    @Test
    public void names() throws IOException {
        check("local_unbound", "local_binds", "local_files");
    }

    @Test
    public void connections() throws IOException {
        check("local_connect_errors", "local_listener", "local_ends", "local_options");
    }

    @Test
    public void datagrams() throws IOException {
        check("local_datagrams");
    }

    @Test
    public void pairs() throws IOException {
        check("local_pairs");
    }

    @Test
    public void waits() throws IOException {
        check("local_waits");
    }

    @Test
    public void withoutThreads() throws IOException {
        threads = false;
        check("local_unbound", "local_binds", "local_files", "local_connect_errors", "local_listener", "local_ends", "local_options",
                "local_datagrams", "local_pairs");
    }

}
