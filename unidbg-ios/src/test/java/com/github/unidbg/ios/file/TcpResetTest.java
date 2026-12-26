package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.DarwinEmulatorBuilder;
import org.junit.Test;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.StandardSocketOptions;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.Assert.assertEquals;

/**
 * A reset that comes while the events of a socket are looked up: they are those from before it, or all of those from after it.
 */
public class TcpResetTest {

    private static final int COUNT = 500;

    @Test
    public void testEvents() throws Exception {
        final int connected = DarwinFileIO.POLLOUT;
        final int reset = DarwinFileIO.POLLIN | DarwinFileIO.INPUT_ENDED | DarwinFileIO.POLLOUT | DarwinFileIO.OUTPUT_ENDED;
        ExecutorService service = Executors.newSingleThreadExecutor();
        try (Emulator<?> emulator = DarwinEmulatorBuilder.for64Bit().build();
             ServerSocketChannel server = ServerSocketChannel.open().bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0))) {
            for (int i = 0; i < COUNT; i++) {
                TcpSocket socket = new TcpSocket(emulator);
                socket.connect((InetSocketAddress) server.getLocalAddress());
                SocketChannel peer = server.accept();
                peer.setOption(StandardSocketOptions.SO_LINGER, 0);
                int events;
                do {
                    events = socket.getPollEvents();
                } while (events != connected);
                Future<?> closed = service.submit(() -> {
                    peer.close();
                    return null;
                });
                do {
                    events = socket.getPollEvents();
                } while (events == connected);
                assertEquals("round " + i, reset, events);
                closed.get();
                socket.close();
            }
        } finally {
            service.shutdown();
        }
    }

}
