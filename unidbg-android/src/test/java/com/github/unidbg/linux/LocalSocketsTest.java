package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.StatStructure;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.linux.file.LocalSocketIO;
import com.github.unidbg.memory.SvcMemory;
import org.junit.Test;

import java.io.IOException;

import static org.junit.Assert.assertEquals;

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
    public void closedReceiver() throws IOException {
        check(11, "closed_receiver");
    }

    @Test
    public void namesOfConnections() throws IOException {
        check(11, "names_of_connections");
    }

    /** Java answers with the same. */
    @Test
    public void service() {
        try (AndroidApp app = builder("local_sockets", "arm64-v8a", new Unicorn2Factory(false)).setSyscallHandler(ServiceHandler::new).open()) {
            app.load();
            assertEquals(111, app.call("service").intValue());
        }
    }

    private static class ServiceHandler extends ARM64SyscallHandler {

        ServiceHandler(SvcMemory svcMemory) {
            super(svcMemory);
        }

        @Override
        protected AndroidFileIO createLocalSocketIO(Emulator<?> emulator, int sdk) {
            return new LocalSocketIO(emulator, sdk) {
                @Override
                protected SocketHandler resolveHandler(String path) {
                    return "/dev/socket/unidbg".equals(path) ? new Echo() : super.resolveHandler(path);
                }
            };
        }
    }

    private static class Echo implements LocalSocketIO.SocketHandler {

        @Override
        public byte[] handle(byte[] request) {
            return request;
        }

        @Override
        public int fstat(StatStructure stat) {
            return 0;
        }
    }

    @Test
    public void logEntry() throws IOException {
        checkSinceAndroid6(1, "log_entry");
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
