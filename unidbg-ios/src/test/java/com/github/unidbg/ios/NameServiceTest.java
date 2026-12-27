package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * The names of hosts, which mDNSResponder resolves on a device. The functions are in src/test/native/name_service.c.
 */
public class NameServiceTest extends AbstractNativeTest {

    public NameServiceTest() {
        super("libname_service.dylib");
    }

    @Test
    public void addresses() throws IOException {
        check("name_numbers", "name_local", "name_unknown");
    }

    @Test
    public void names() throws IOException {
        check("name_of_address");
    }

    @Test
    public void queries() throws IOException {
        check("name_queries", "name_with_interface", "name_shared_connection");
    }

    @Test
    public void threads() throws IOException {
        check("name_threads");
    }

    @Test
    public void async() throws IOException {
        check("name_async");
    }

    @Test
    public void control() throws IOException {
        check("control_socket", "control_sources");
    }

    @Test
    public void withoutThreads() throws IOException {
        threads = false;
        check("name_numbers", "name_local", "name_unknown", "name_of_address", "name_queries", "name_shared_connection", "control_sources");
    }

}
