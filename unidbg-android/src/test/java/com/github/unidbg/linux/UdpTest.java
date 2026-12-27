package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import org.junit.Test;

/** Datagrams between sockets of the guest, through the network of the host. In src/test/native/android/udp.c. */
public class UdpTest extends NativeLibraryTest {

    private boolean threads = true;

    public UdpTest() {
        super("udp");
    }

    @Override
    protected void configure(AndroidEmulator emulator) {
        emulator.getSyscallHandler().setEnableThreadDispatcher(threads);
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
    public void closing() throws Exception {
        check(0, "closing");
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
    public void manyMessages() throws Exception {
        check(0, "many_messages");
    }

    @Test
    public void waitForMessages() throws Exception {
        check(0, "wait_for_messages");
    }

    @Test
    public void waitForMessagesAlone() throws Exception {
        check(0, "wait_for_messages_alone");
        threads = false;
        check(0, "wait_for_messages_alone");
        check(0, "many_messages");
    }

    @Test
    public void elsewhere() throws Exception {
        check(0, "elsewhere");
    }

    @Test
    public void connectLater() throws Exception {
        check(0, "connect_later");
    }

    @Test
    public void groups() throws Exception {
        check(0, "groups");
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
