package com.github.unidbg.linux;

import org.junit.Test;

/** Datagrams between sockets of the guest, through the network of the host. In src/test/native/android/udp.c. */
public class UdpTest extends NativeLibraryTest {

    public UdpTest() {
        super("udp");
    }

    @Test
    public void addresses() throws Exception {
        check(0, "addresses");
    }

    @Test
    public void sendAndReceive() throws Exception {
        check(0, "send_and_receive");
    }

    @Test
    public void errors() throws Exception {
        check(0, "errors");
    }

    @Test
    public void waiting() throws Exception {
        check(0, "waiting");
    }

    @Test
    public void threads() throws Exception {
        check(0, "threads");
    }

    @Test
    public void messages() throws Exception {
        check(0, "messages");
    }

    @Test
    public void ipv6() throws Exception {
        check(0, "ipv6");
    }

    @Test
    public void tcpTimeout() throws Exception {
        check(0, "tcp_timeout");
    }

}
