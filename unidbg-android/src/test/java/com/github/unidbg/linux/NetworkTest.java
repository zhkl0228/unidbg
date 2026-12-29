package com.github.unidbg.linux;

import org.junit.Test;

import java.io.IOException;

/**
 * What sockets do besides sending and receiving, and what netlink and ioctl tell about the network interfaces.
 */
public class NetworkTest extends NativeLibraryTest {

    public NetworkTest() {
        super("network");
    }

    @Test
    public void waitForAllOfTcp() throws IOException {
        check(111111, "wait_for_all_of_tcp");
    }

    @Test
    public void waitForAllOfLocal() throws IOException {
        check(101111, "wait_for_all_of_local");
    }

    @Test
    public void flags() throws IOException {
        check(1111111, "flags");
    }

    @Test
    public void corked() throws IOException {
        check(111111, "corked");
    }

    @Test
    public void shutDownDatagrams() throws IOException {
        check(11111, "shut_down_datagrams");
    }

    @Test
    public void states() throws IOException {
        check(1111, "states");
    }

    @Test
    public void interfaces() throws IOException {
        check(11111, "interfaces");
    }

    @Test
    public void routes() throws IOException {
        check(1111111, "routes");
    }

    @Test
    public void longRequests() throws IOException {
        check(1111, "long_requests");
    }

    @Test
    public void dropped() throws IOException {
        check(111, "dropped");
    }

    @Test
    public void timeouts() throws IOException {
        check(1111, "timeouts");
    }

    @Test
    public void namesOfNetlink() throws IOException {
        check(1111111, "names_of_netlink");
    }

    @Test
    public void listOfLibrary() throws IOException {
        checkAndroid16(111, "list_of_library");
    }

    @Test
    public void waitsInVain() throws IOException {
        check(11111, "waits_in_vain");
    }

}
