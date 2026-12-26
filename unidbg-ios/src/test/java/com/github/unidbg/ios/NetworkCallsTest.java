package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * What CFNetwork and SystemConfiguration ask the kernel. The functions are in src/test/native/network_calls.c.
 */
public class NetworkCallsTest extends AbstractNativeTest {

    public NetworkCallsTest() {
        super("libnetwork_calls.dylib");
    }

    @Test
    public void guards() throws IOException {
        check("network_guards");
    }

    @Test
    public void sockets() throws IOException {
        check("network_events", "network_connections");
    }

    @Test
    public void interfaces() throws IOException {
        check("network_interfaces");
    }

    @Test
    public void threads() throws IOException {
        check("network_threads");
    }

}
