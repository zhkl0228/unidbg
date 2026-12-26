package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * kqueues and semaphores, and the sources and channels of libdispatch, which are made with them
 */
public class KQueueIoTest extends AbstractNativeTest {

    public KQueueIoTest() {
        super("libkqueue_io.dylib");
    }

    @Test
    public void pipes() throws IOException {
        check("pipe_events", "pipe_end_events");
    }

    @Test
    public void flags() throws IOException {
        check("event_flags", "extended_events");
    }

    @Test
    public void tcp() throws IOException {
        check("tcp_events", "tcp_space_events");
    }

    @Test
    public void lowWaterMarks() throws IOException {
        check("pipe_low_water", "socket_low_water");
    }

    @Test
    public void messages() throws IOException {
        check("message_events");
    }

    @Test
    public void userEvents() throws IOException {
        check("user_events");
    }

    @Test
    public void timers() throws IOException {
        check("timer_events");
    }

    @Test
    public void signals() throws IOException {
        check("signal_events");
    }

    @Test
    public void waits() throws IOException {
        check("event_waits");
    }

    @Test
    public void nested() throws IOException {
        check("nested_kqueues");
    }

    @Test
    public void readSources() throws IOException {
        check("read_sources");
    }

    @Test
    public void writeSources() throws IOException {
        check("write_sources");
    }

    @Test
    public void otherSources() throws IOException {
        check("other_sources");
    }

    @Test
    public void fileSources() throws IOException {
        check("file_sources");
    }

    @Test
    public void semaphores() throws IOException {
        check("semaphores", "semaphore_waits");
    }

    @Test
    public void channels() throws IOException {
        check("dispatch_channels");
    }

    @Test
    public void fileChannels() throws IOException {
        check("file_channels");
    }

    /** A call that waits does so in Java. */
    @Test
    public void withoutThreads() throws IOException {
        threads = false;
        check("pipe_events", "pipe_end_events", "event_flags", "extended_events", "pipe_low_water", "socket_low_water", "tcp_events", "message_events", "user_events", "timer_events", "nested_kqueues", "semaphores");
    }

}
