package com.github.unidbg.linux;

import org.junit.Test;

import java.io.IOException;

/**
 * The options of sockets, pairs of them, and what socket refuses. The functions are in src/test/native/android/sockets.c, the
 * numbers are what they return on Linux.
 */
public class SocketsTest extends NativeLibraryTest {

    public SocketsTest() {
        super("sockets");
    }

    @Test
    public void kinds() throws IOException {
        check(11111, "kinds");
    }

    @Test
    public void options() throws IOException {
        check(1111, "options");
    }

    @Test
    public void wrongOptions() throws IOException {
        check(11111, "wrong_options");
    }

    @Test
    public void refusedKinds() throws IOException {
        check(11111, "refused_kinds");
    }

    @Test
    public void datagramPair() throws IOException {
        check(1111111, "datagram_pair");
    }

    @Test
    public void peerCredentials() throws IOException {
        check(11, "peer_credentials");
    }

    @Test
    public void acceptedOptions() throws IOException {
        check(1111, "accepted_options");
    }

}
