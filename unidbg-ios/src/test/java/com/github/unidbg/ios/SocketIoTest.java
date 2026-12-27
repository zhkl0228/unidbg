package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * Sockets, pipes and poll
 */
public class SocketIoTest extends AbstractNativeTest {

    public SocketIoTest() {
        super("libsocket_io.dylib");
    }

    @Test
    public void pipes() throws IOException {
        check("pipes", "pipe_space", "pipe_ends");
    }

    @Test
    public void pipeWaits() throws IOException {
        check("pipe_waits");
    }

    @Test
    public void poll() throws IOException {
        check("poll_masks", "time_limits");
    }

    @Test
    public void select() throws IOException {
        check("selects");
    }

    @Test
    public void streamPair() throws IOException {
        check("stream_pair", "stream_pair_waits");
    }

    @Test
    public void datagramPair() throws IOException {
        check("datagram_pair");
    }

    @Test
    public void vectors() throws IOException {
        check("vector_reads");
    }

    @Test
    public void messages() throws IOException {
        check("stream_messages", "datagram_messages");
    }

    @Test
    public void tcpConnect() throws IOException {
        check("tcp_unconnected", "tcp_connect", "tcp_refused");
    }

    @Test
    public void tcpEnds() throws IOException {
        check("tcp_shutdown", "tcp_reset", "tcp_statistics");
    }

    @Test
    public void tcpWaits() throws IOException {
        check("tcp_waits");
    }

    @Test
    public void signals() throws IOException {
        check("actions", "signals");
    }

    @Test
    public void options() throws IOException {
        check("options", "descriptors");
    }

    @Test
    public void udp() throws IOException {
        check("udp", "internet_options", "groups");
    }

    @Test
    public void closed() throws IOException {
        check("closed_pipes", "closed_sockets", "closed_selections");
    }

    /** A call that waits does so in Java. */
    @Test
    public void withoutThreads() throws IOException {
        threads = false;
        check("pipes", "pipe_space", "pipe_ends", "poll_masks", "time_limits", "stream_pair", "datagram_pair", "tcp_unconnected",
                "tcp_connect", "tcp_refused", "tcp_shutdown", "tcp_reset", "actions", "options", "descriptors", "ipv6");
    }

    @Test
    public void ipv6() throws IOException {
        check("ipv6");
    }

}
