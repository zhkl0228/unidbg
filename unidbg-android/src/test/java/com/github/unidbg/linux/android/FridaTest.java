package com.github.unidbg.linux.android;

import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.frida.FridaVersion;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.Timeout;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.PrintStream;
import java.net.ServerSocket;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeNotNull;
import static org.junit.Assume.assumeTrue;

/**
 * Scripts of Frida in src/test/resources/frida, which hook the library of src/test/native/android/frida_target.c. As the gadget is
 * downloaded for them, they only run with -Dtest.frida=true, and what needs a tool of Frida with -Dtest.frida.client=/path/to/frida.
 */
public class FridaTest {

    private static final String LIBRARY = "src/test/native/android/libs/arm64-v8a/libfrida_target.so";
    private static final String SCRIPTS = "src/test/resources/frida/";

    @Rule
    public final Timeout timeout = new Timeout(3, TimeUnit.MINUTES);

    @Before
    public void setUp() {
        assumeTrue(Boolean.getBoolean("test.frida"));
    }

    private static AndroidApp open(BackendFactory factory) {
        return AndroidApp.builder(new File(LIBRARY)).addBackendFactory(factory).open();
    }

    @Test
    public void hooks() {
        for (BackendFactory factory : TestBackends.of(true)) {
            try (AndroidApp app = open(factory)) {
                app.loadFrida(new File(SCRIPTS, "hooks.js"));
                app.load();
                assertEquals(300, app.call("get_initialized").intValue());
                assertEquals(1005, app.call("call_add", 2, 3).intValue());
                assertEquals(1006, app.call("add_in_thread", 5).intValue());
                assertEquals(1, app.call("try_license", "wrong").intValue());
                assertEquals(0, app.call("try_license", "secret").intValue());
            }
        }
    }

    @Test
    public void versions() {
        for (FridaVersion version : FridaVersion.values()) {
            try (AndroidApp app = open(TestBackends.of(true).get(0))) {
                app.setFridaVersion(version);
                app.loadFrida(new File(SCRIPTS, "hooks.js"));
                app.load();
                assertEquals(version.name(), 1005, app.call("call_add", 2, 3).intValue());
            }
        }
    }

    @Test
    public void features() {
        for (BackendFactory factory : TestBackends.of(true)) {
            try (AndroidApp app = open(factory)) {
                app.loadFrida(new File(SCRIPTS, "features.js"));
                app.load();
                assertEquals(factory.getClass().getSimpleName(), 0, app.call("get_failures").intValue());
            }
        }
    }

    /**
     * A thread of the gadget writes it, which has its turn before the call returns.
     */
    @Test
    public void output() {
        PrintStream out = System.out;
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        System.setOut(new PrintStream(buffer, true));
        try (AndroidApp app = open(TestBackends.of(true).get(0))) {
            app.loadFrida(new File(SCRIPTS, "hooks.js"));
            assertTrue(buffer.toString(), buffer.toString().endsWith("script runs\n"));
            app.load();
            assertTrue(buffer.toString(), buffer.toString().endsWith("added libfrida_target.so\n"));
            app.call("call_add", 2, 3);
            assertTrue(buffer.toString(), buffer.toString().endsWith("add 2 3\n"));
        } finally {
            System.setOut(out);
        }
    }

    @Test
    public void olderSystem() {
        try (AndroidApp app = AndroidApp.builder(new File(LIBRARY)).setSdk(23).open()) {
            app.loadFrida(new File(SCRIPTS, "hooks.js"));
        } catch (UnsupportedOperationException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("Android 16"));
            return;
        }
        throw new AssertionError("Frida does not know the linker of Android 6 that is not there");
    }

    /**
     * The tool has its script run before the library is loaded, and gets the answers once Java serves it.
     */
    @Test
    public void tool() throws IOException, InterruptedException {
        String client = System.getProperty("test.frida.client");
        assumeNotNull(client);
        int port;
        try (ServerSocket socket = new ServerSocket(0)) {
            port = socket.getLocalPort();
        }
        for (BackendFactory factory : TestBackends.of(true)) {
            try (AndroidApp app = open(factory)) {
                Process process = new ProcessBuilder("sh", "-c", "sleep 3; exec \"$0\" \"$@\"", client, "-H", "127.0.0.1:" + port, "-f", "re.frida.Gadget",
                        "-l", new File(SCRIPTS, "hooks.js").getPath(), "-q", "-t", "2").redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.INHERIT).start();
                app.listenFrida(port);
                app.load();
                assertEquals(1005, app.call("call_add", 2, 3).intValue());
                app.serveFrida();
                assertEquals(0, process.waitFor());
                assertEquals(5, app.call("call_add", 2, 3).intValue());
            }
        }
    }

}
