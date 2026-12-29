package com.github.unidbg.ios;

import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.HypervisorFactory;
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
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeNotNull;
import static org.junit.Assume.assumeTrue;

/**
 * Scripts of Frida, those of the test for Android as well, which hook the library of src/test/native/frida_target.m. As the gadget is
 * downloaded for them, they only run with -Dtest.frida=true, and what needs a tool of Frida with -Dtest.frida.client=/path/to/frida.
 */
public class FridaTest extends AbstractNativeTest {

    private static final File SCRIPTS = new File("../unidbg-android/src/test/resources/frida");
    private static final File OBJC_SCRIPT = new File("src/test/resources/frida/objc.js");

    @Rule
    public final Timeout timeout = new Timeout(3, TimeUnit.MINUTES);

    public FridaTest() {
        super("libfrida_target.dylib");
    }

    @Before
    public void setUp() {
        assumeTrue(Boolean.getBoolean("test.frida"));
    }

    /**
     * @return what opens the library with each backend, and on a Mac also with the libraries of its own system
     */
    private List<Supplier<DarwinApp>> getSystems() {
        List<Supplier<DarwinApp>> systems = new ArrayList<>();
        for (BackendFactory factory : backendFactories()) {
            systems.add(() -> open(libraryName, factory));
        }
        if (Boolean.getBoolean("test.hypervisor")) {
            systems.add(() -> DarwinApp.builder(new File(BINARIES, "macos/" + libraryName)).setHostSystem().addBackendFactory(new HypervisorFactory(false)).open());
        }
        return systems;
    }

    @Test
    public void hooks() {
        for (Supplier<DarwinApp> system : getSystems()) {
            try (DarwinApp app = system.get()) {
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
            try (DarwinApp app = open(libraryName, backendFactories()[0])) {
                app.setFridaVersion(version);
                app.loadFrida(new File(SCRIPTS, "hooks.js"));
                app.load();
                assertEquals(version.name(), 1005, app.call("call_add", 2, 3).intValue());
            }
        }
    }

    @Test
    public void features() {
        for (Supplier<DarwinApp> system : getSystems()) {
            try (DarwinApp app = system.get()) {
                app.loadFrida(new File(SCRIPTS, "features.js"));
                app.load();
                assertEquals(app.getEmulator().getBackend().getClass().getSimpleName(), 0, app.call("get_failures").intValue());
            }
        }
    }

    /**
     * Methods of a class, by the bridge that comes with the script.
     */
    @Test
    public void classes() {
        PrintStream out = System.out;
        for (Supplier<DarwinApp> system : getSystems()) {
            ByteArrayOutputStream buffer = new ByteArrayOutputStream();
            System.setOut(new PrintStream(buffer, true));
            try (DarwinApp app = system.get()) {
                app.loadFrida(OBJC_SCRIPT);
                app.load();
                assertEquals(5, app.call("get_level").intValue());
                assertEquals("Hello Frida!", app.call("greet", "you").getString());
                assertTrue(buffer.toString(), buffer.toString().endsWith("-[FridaGreeter greet:] you\n"));
            } finally {
                System.setOut(out);
            }
        }
    }

    /**
     * The library is there before the tool, whose script can use its classes at once then.
     */
    @Test
    public void tool() throws IOException, InterruptedException {
        String client = System.getProperty("test.frida.client");
        assumeNotNull(client);
        int port;
        try (ServerSocket socket = new ServerSocket(0)) {
            port = socket.getLocalPort();
        }
        for (Supplier<DarwinApp> system : getSystems()) {
            try (DarwinApp app = system.get()) {
                app.load();
                Process process = new ProcessBuilder("sh", "-c", "sleep 3; exec \"$0\" \"$@\"", client, "-H", "127.0.0.1:" + port, "-f", "re.frida.Gadget",
                        "-l", OBJC_SCRIPT.getPath(), "-q", "-t", "2").redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.INHERIT).start();
                app.listenFrida(port);
                assertEquals(5, app.call("get_level").intValue());
                assertEquals("Hello Frida!", app.call("greet", "you").getString());
                app.serveFrida();
                assertEquals(0, process.waitFor());
                assertEquals("Hello you", app.call("greet", "you").getString());
            }
        }
    }

}
