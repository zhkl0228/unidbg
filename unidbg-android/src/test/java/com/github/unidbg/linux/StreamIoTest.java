package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.sun.jna.Platform;
import org.junit.Test;

import java.io.IOException;

import static org.junit.Assume.assumeTrue;

/** Pipes and connections that are full, closed or not there yet. In src/test/native/android/stream_io.c. */
public class StreamIoTest extends NativeLibraryTest {

    private boolean threads = true;

    public StreamIoTest() {
        super("stream_io");
    }

    @Override
    protected void configure(AndroidEmulator emulator) {
        emulator.getSyscallHandler().setEnableThreadDispatcher(threads);
    }

    @Test
    public void otherFiles() throws IOException {
        check(0, "other_files");
    }

    @Test
    public void nonBlock() throws IOException {
        check(0, "nonblock");
    }

    @Test
    public void pipeFill() throws IOException {
        check(0, "pipe_fill");
        check(0, "pipe_size");
    }

    @Test
    public void pipeBroken() throws IOException {
        check(0, "pipe_broken");
    }

    @Test
    public void pipeWaits() throws IOException {
        check(0, "pipe_waits");
        check(0, "pipe_waits_broken");
    }

    @Test
    public void pairFill() throws IOException {
        check(0, "pair_fill");
    }

    @Test
    public void pairBroken() throws IOException {
        check(0, "pair_broken");
        check(0, "pair_shutdown");
    }

    @Test
    public void pairWaits() throws IOException {
        check(0, "pair_waits");
    }

    @Test
    public void packets() throws IOException {
        check(0, "packets");
    }

    @Test
    public void messagesWait() throws IOException {
        check(0, "messages_wait");
    }

    @Test
    public void tcpUnconnected() throws IOException {
        check(0, "tcp_unconnected");
    }

    @Test
    public void tcpListener() throws IOException {
        check(0, "tcp_listener");
    }

    @Test
    public void tcpConnect() throws IOException {
        check(0, "tcp_connect");
        check(0, "tcp_refused");
    }

    @Test
    public void tcpPending() throws IOException {
        assumeTrue("Other hosts refuse a connection that the listener has no room for", Platform.isLinux());
        check(0, "tcp_pending");
    }

    @Test
    public void tcpEnd() throws IOException {
        check(0, "tcp_ended");
        check(0, "tcp_reset");
        check(0, "tcp_shutdown");
    }

    @Test
    public void tcpWaits() throws IOException {
        check(0, "tcp_waits");
    }

    @Test
    public void datagrams() throws IOException {
        check(0, "datagrams");
    }

    @Test
    public void edges() throws IOException {
        check(0, "edges");
    }

    @Test
    public void withoutThreadDispatcher() throws IOException {
        threads = false;
        for (String function : new String[]{"nonblock", "pipe_size", "pipe_broken", "tcp_unconnected", "tcp_connect", "tcp_refused",
                "tcp_ended", "tcp_reset", "tcp_shutdown", "datagrams", "edges"}) {
            check(0, function);
        }
    }

}
