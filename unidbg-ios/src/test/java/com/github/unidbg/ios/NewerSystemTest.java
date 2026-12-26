package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * The functions of the system since iOS 8, which the libraries of iOS 7.1 do not have. The functions are in
 * src/test/native/newer_system.c.
 */
public class NewerSystemTest extends AbstractNativeTest {

    public NewerSystemTest() {
        super("libnewer_system.dylib");
    }

    @Test
    public void files() throws IOException {
        check("files_at", "file_times", "directories");
    }

    @Test
    public void clocks() throws IOException {
        check("clocks", "clocks_never_go_back", "clocks_of_running", "mach_clocks");
    }

    @Test
    public void threads() throws IOException {
        check("memory", "matrices", "qos_classes", "ulocks");
    }

    @Test
    public void dispatch() throws IOException {
        check("dispatch_blocks", "dispatch_queues", "dispatch_queue_classes", "dispatch_waits", "dispatch_activates", "dispatch_global_queues");
    }

}
