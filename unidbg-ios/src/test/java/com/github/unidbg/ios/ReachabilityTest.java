package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * SystemConfiguration and Network, whose stand-ins tell that the device is in a WiFi network. The functions are in
 * src/test/native/reachability.m.
 */
public class ReachabilityTest extends AbstractNativeTest {

    public ReachabilityTest() {
        super("libreachability.dylib");
    }

    @Test
    public void flags() throws IOException {
        check("reach_interfaces", "reach_flags", "reach_errors", "reach_objects");
    }

    @Test
    public void callbacks() throws IOException {
        check("reach_run_loop", "reach_queue", "reach_paths");
    }

    @Test
    public void store() throws IOException {
        check("reach_store", "reach_settings", "reach_wifi");
    }

}
