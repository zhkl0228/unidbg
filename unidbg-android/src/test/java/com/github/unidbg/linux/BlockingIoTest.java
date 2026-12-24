package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.unix.UnixEmulator;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.Timeout;

import java.io.File;
import java.io.IOException;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertEquals;

/**
 * Threads that wait for each other through file descriptors, with the thread dispatcher. The source is
 * src/test/native/android/blocking_io.c, the expected values are those of Linux.
 */
public class BlockingIoTest {

    /** Where a call waits in Java the test never ends. */
    @Rule
    public final Timeout timeout = new Timeout(2, TimeUnit.MINUTES);

    private AndroidEmulator emulator;
    private Module module;
    private String environment;

    private void check(Runnable check) throws IOException {
        for (BackendFactory factory : new BackendFactory[]{new Unicorn2Factory(false), new DynarmicFactory(false)}) {
            check(AndroidEmulatorBuilder.for64Bit(), factory, 23, "arm64-v8a", check);
            check(AndroidEmulatorBuilder.for32Bit(), factory, 23, "armeabi-v7a", check);
            check(AndroidEmulatorBuilder.for32Bit(), factory, 19, "armeabi-v7a", check);
        }
    }

    private void check(AndroidEmulatorBuilder builder, BackendFactory factory, int sdk, String abi, Runnable check) throws IOException {
        environment = factory.getClass().getSimpleName() + ", sdk " + sdk + ", " + abi + ": ";
        try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
            this.emulator = emulator;
            Memory memory = emulator.getMemory();
            memory.setLibraryResolver(new AndroidResolver(sdk));
            emulator.getSyscallHandler().setEnableThreadDispatcher(true);
            module = memory.load(new File("src/test/native/android/libs/" + abi + "/libblocking_io.so"));
            check.run();
        }
    }

    private void assertCall(int expected, String function) {
        assertEquals(environment + function, expected, module.callFunction(emulator, function).intValue());
    }

    @Test
    public void sockets() throws IOException {
        check(() -> {
            assertCall(5, "pair_recv");
            assertCall(6, "pair_read");
            assertCall(4, "pair_until_closed");
            assertCall(300000, "pair_large");
            assertCall(502600, "ping_pong");
            assertCall(21021, "tcp");
        });
    }

    @Test
    public void pipes() throws IOException {
        check(() -> {
            assertCall(12, "pipe_until_closed");
            assertCall(300000, "pipe_large");
            assertCall(80008000, "pipe_buffered");
            assertCall(805, "event");
        });
    }

    @Test
    public void nonBlocking() throws IOException {
        check(() -> {
            assertCall(-UnixEmulator.EAGAIN, "pipe_nonblocking");
            assertCall(-UnixEmulator.EAGAIN, "pair_nonblocking");
            assertCall(11103, "socket_flags"); // EAGAIN, then 3 bytes
        });
    }

    @Test
    public void pollAndSelect() throws IOException {
        check(() -> {
            assertCall(113, "pair_poll");
            assertCall(1415, "pair_poll_both");
            assertCall(114, "pipe_select");
            assertCall(2011000, "select_sets");
        });
    }

    /** The handler runs while the call waits. */
    @Test
    public void signals() throws IOException {
        check(() -> {
            assertCall(10030996, "read_signal");
            assertCall(104, "read_slow_handler");
            assertCall(-1004, "poll_signal");
            assertCall(-1039, "select_signal");
            assertCall(101414, "futex_signal");
        });
    }

    @Test
    public void errno() throws IOException {
        check(() -> {
            assertCall(-1000 - UnixEmulator.ECONNREFUSED, "refused");
            assertCall(90909, "bad_fd"); // EBADF of read, close and fcntl
            assertCall(3232, "broken_pipe"); // EPIPE of a pipe and a socket pair
        });
    }

    @Test
    public void addresses() throws IOException {
        check(() -> {
            assertCall(2, "udp_peer");
            assertCall(1271616, "tcp_addresses");
            assertCall(119, "interface_address"); // ENODEV for a name that is not there
        });
    }

    @Test
    public void shutdown() throws IOException {
        check(() -> assertCall(10732507, "tcp_half_close")); // ENOTCONN and EPIPE, then the reply
    }

    @Test
    public void epoll() throws IOException {
        check(() -> {
            assertCall(110110110, "epoll_level");
            assertCall(101040505, "epoll_edge");
            assertCall(0x1120c3, "epoll_end"); // the events of closed pipes and sockets
            assertCall(217010909, "epoll_errors"); // ENOENT, EEXIST, EPERM and EBADF
            assertCall(1231110110, "epoll_control");
            assertCall(54054, "epoll_tcp");
            assertCall(14, "epoll_signal");
        });
    }

}
