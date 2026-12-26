package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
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
        final int connected = AndroidFileIO.POLLOUT;
        final int reset = AndroidFileIO.POLLIN | AndroidFileIO.POLLOUT | AndroidFileIO.POLLERR | AndroidFileIO.POLLHUP | AndroidFileIO.POLLRDHUP;
        ExecutorService service = Executors.newSingleThreadExecutor();
        try (Emulator<?> emulator = AndroidEmulatorBuilder.for64Bit().build();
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
