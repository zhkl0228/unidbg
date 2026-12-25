package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.memory.Memory;
import org.junit.Test;

import java.io.File;
import java.io.IOException;

import static org.junit.Assert.assertEquals;

/**
 * Sockets, pipes and poll. In src/test/native/socket_io.c, whose functions return 0 or the line of what was wrong.
 */
public class SocketIoTest {

    private boolean threads = true;

    private void check(String... symbolNames) throws IOException {
        for (BackendFactory factory : new BackendFactory[]{new Unicorn2Factory(false), new DynarmicFactory(false)}) {
            try (Emulator<DarwinFileIO> emulator = DarwinEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
                Memory memory = emulator.getMemory();
                memory.setLibraryResolver(new DarwinResolver());
                emulator.getSyscallHandler().setEnableThreadDispatcher(threads);
                Module module = memory.load(new File("src/test/resources/example_binaries/libsocket_io.dylib"));
                for (String symbolName : symbolNames) {
                    assertEquals(symbolName + " on " + emulator.getBackend().getClass().getSimpleName(), 0, module.callFunction(emulator, "_" + symbolName).intValue());
                }
            }
        }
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
    public void tcpConnect() throws IOException {
        check("tcp_unconnected", "tcp_connect", "tcp_refused");
    }

    @Test
    public void tcpEnds() throws IOException {
        check("tcp_shutdown", "tcp_reset");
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
        check("udp");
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
