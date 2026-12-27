package com.github.unidbg.linux;

import org.junit.Test;

import java.io.IOException;

/**
 * Local sockets with a name, and the descriptors and credentials that go over them.
 */
public class LocalSocketsTest extends NativeLibraryTest {

    public LocalSocketsTest() {
        super("local_sockets");
    }

    @Test
    public void byPath() throws IOException {
        check(1111111, "by_path");
    }

    @Test
    public void abstractNames() throws IOException {
        check(11111, "abstract_names");
    }

    @Test
    public void errors() throws IOException {
        check(1111111, "errors");
    }

    @Test
    public void backlog() throws IOException {
        check(1111, "backlog");
    }

    @Test
    public void datagrams() throws IOException {
        check(111111, "datagrams");
    }

    @Test
    public void packets() throws IOException {
        check(11, "packets");
    }

    @Test
    public void passFiles() throws IOException {
        check(11111, "pass_files");
    }

    @Test
    public void lostFiles() throws IOException {
        check(11111, "lost_files");
    }

    @Test
    public void wrongControl() throws IOException {
        check(11111, "wrong_control");
    }

    @Test
    public void credentials() throws IOException {
        check(11111, "credentials");
    }

    @Test
    public void withThreads() throws IOException {
        check(111, "with_threads");
    }

    @Test
    public void fullBacklog() throws IOException {
        check(11, "full_backlog");
    }

    @Test
    public void ended() throws IOException {
        check(1111, "ended");
    }

    @Test
    public void closedMeanwhile() throws IOException {
        check(11111, "closed_meanwhile");
    }

}
