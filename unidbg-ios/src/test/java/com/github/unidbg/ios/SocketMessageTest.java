package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * Descriptors that are sent over a socket, and the flags of a receive. The functions are in src/test/native/socket_message.c.
 */
public class SocketMessageTest extends AbstractNativeTest {

    public SocketMessageTest() {
        super("libsocket_message.dylib");
    }

    @Test
    public void files() throws IOException {
        check("files_on_stream", "files_with_datagrams", "files_on_their_way", "files_refused", "files_without_room");
    }

    @Test
    public void waitsForFiles() throws IOException {
        check("files_waits", "waits_for_all_with_files");
    }

    @Test
    public void waitsForAll() throws IOException {
        check("stream_waits_for_all", "flags_of_messages");
    }

    @Test
    public void waitsForAllOnTcp() throws IOException {
        check("tcp_waits_for_all", "tcp_waits_for_nothing");
    }

    @Test
    public void withoutThreads() throws IOException {
        threads = false;
        check("files_on_stream", "files_with_datagrams", "files_on_their_way", "files_refused", "files_without_room", "flags_of_messages",
                "tcp_waits_for_nothing");
    }

}
