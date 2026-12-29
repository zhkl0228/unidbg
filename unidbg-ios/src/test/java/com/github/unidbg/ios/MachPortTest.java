package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * Mach ports, the messages that go through them, and memory. The functions are in src/test/native/mach_ports.c.
 */
public class MachPortTest extends AbstractNativeTest {

    public MachPortTest() {
        super("libmach_ports.dylib");
    }

    @Test
    public void rights() throws IOException {
        check("port_names", "port_rights", "port_attributes");
    }

    @Test
    public void registered() throws IOException {
        check("registered_ports");
    }

    @Test
    public void sets() throws IOException {
        check("port_sets");
    }

    @Test
    public void notifications() throws IOException {
        check("port_notifications");
    }

    @Test
    public void messages() throws IOException {
        check("message_headers", "message_contents", "message_sizes");
    }

    @Test
    public void queues() throws IOException {
        check("message_queue");
    }

    @Test
    public void waits() throws IOException {
        check("message_waits");
    }

    @Test
    public void events() throws IOException {
        check("message_events_of_sets");
    }

    @Test
    public void timers() throws IOException {
        check("timer_ports");
    }

    @Test
    public void semaphores() throws IOException {
        check("semaphore_ports");
    }

    @Test
    public void sources() throws IOException {
        check("message_sources");
    }

    @Test
    public void memory() throws IOException {
        check("memory_at_addresses", "memory_of_large_blocks");
    }

}
