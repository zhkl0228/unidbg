package com.github.unidbg.ios;

import com.github.unidbg.arm.backend.BackendFactory;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import org.apache.commons.io.FileUtils;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeTrue;

/**
 * Programs of macOS with the libraries of the Mac that this runs on: they print what they print without unidbg. Their sources are
 * in src/test/native/macos.
 */
@RunWith(Parameterized.class)
public class HostSystemTest {

    @Parameterized.Parameters
    public static BackendFactory[] factories() {
        return AbstractNativeTest.backendFactories();
    }

    @Parameterized.Parameter
    public BackendFactory factory;

    private static final File BINARIES = new File("src/test/resources/example_binaries/macos");

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    @Before
    public void mac() {
        assumeTrue("needs a Mac", Boolean.getBoolean("test.hypervisor"));
    }

    private static final class Output {
        final int status;
        final List<String> lines;

        Output(int status, String text) {
            this.status = status;
            this.lines = Arrays.asList(text.split("\n"));
        }
    }

    private DarwinApp.Builder builder(File file) throws IOException {
        return DarwinApp.builder(file).addBackendFactory(factory).setRootDir(folder.newFolder());
    }

    /**
     * The file for standard output of the emulator is not used, as it writes to the one of Java too.
     */
    private Output run(DarwinApp.Builder builder, String... args) throws IOException {
        PrintStream out = System.out;
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        System.setOut(new PrintStream(buffer, true, "UTF-8"));
        try (DarwinApp app = builder.open()) {
            int status = app.run(args); // loads it too, as its initializers already look at the arguments
            return new Output(status, new String(buffer.toByteArray(), StandardCharsets.UTF_8));
        } finally {
            System.setOut(out);
        }
    }

    private Output run(String program, String... args) throws IOException {
        return run(builder(new File(BINARIES, program)).setHostSystem(), args);
    }

    private static void check(Output output, String... lines) {
        assertEquals(Arrays.asList(lines), output.lines);
        assertEquals(0, output.status);
    }

    @Test
    public void foundation() throws IOException {
        String path = new File(BINARIES, "foundation").getAbsolutePath();
        Output output = run("foundation", "-key", "value");
        assertEquals(Arrays.asList(
                "early argc=3 argv0=" + path,
                "objc hello macOS",
                "json {\"a\":true,\"b\":[1,2.5,\"x\"]}",
                "write 1 (null)",
                "read written",
                "removed -1",
                "dispatch 45",
                "thread 42",
                "version Version " + System.getProperty("os.version") + " (Build " + SystemRelease.ofHost().build + ")",
                "arguments " + path + ",-key,value",
                "default value",
                "process foundation " + BINARIES.getAbsolutePath(),
                "path " + path,
                "date 1970-01-02 00:00",
                "available",
                "no end of the line"), output.lines);
        assertEquals(3, output.status);
    }

    @Test
    public void swift() throws IOException {
        check(run("swift_program", "one"),
                "arguments [\"one\"]",
                "json [{\"id\":1,\"name\":\"a\"},{\"id\":2}] 2",
                "area 13.0",
                "caught bad(3)",
                "actor 210",
                "regex key value",
                "url b=c",
                "date 1970-01-01T00:00:00Z",
                "measurement 1000.0 m",
                "sorted [\"a\", \"ä\", \"b\", \"Z\"]");
    }

    @Test
    public void cpp() throws IOException {
        check(run("cpp_program"),
                "caught thrown",
                "derived 1",
                "threads 68 5",
                "future 42",
                "lines 2 size 14",
                "entries 3 removed 4",
                "regex 1 17");
    }

    @Test
    public void security() throws IOException {
        check(run("security"),
                "sha256 ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                "aes 5479a1426ffbb9437f5e9186459022b8",
                "random 0",
                "signature 1",
                "rsa 256 1");
    }

    /**
     * The size of the text is that of the font of the system, as here.
     */
    @Test
    public void drawing() throws IOException {
        check(run("drawing"),
                "pixel 255 128 0 255",
                "pixel 0 0 0 0",
                "size 23.036 16.000",
                "png 1");
    }

    @Test
    public void heap() throws IOException {
        check(run("heap"), "heap", "memory 0: d d 0 0", "two 0: d d", "code 0: 185");
    }

    /**
     * macOS takes no server certificate that is valid for as long as this one, even if it knows the root.
     */
    @Test
    public void network() throws Exception {
        List<String> agents = new ArrayList<>();
        InetSocketAddress address = new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0);
        HttpsServer secureServer = HttpsServer.create(address, 0);
        secureServer.setHttpsConfigurator(new HttpsConfigurator(ConnectionTest.createContext()));
        HttpServer[] servers = {HttpServer.create(address, 0), secureServer};
        for (HttpServer server : servers) {
            server.createContext("/", exchange -> {
                agents.add(exchange.getRequestHeaders().getFirst("User-Agent"));
                byte[] body = exchange.getRequestURI().getPath().getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            });
            server.start();
        }
        try {
            check(run("network", "http://127.0.0.1:" + servers[0].getAddress().getPort() + "/first", "https://127.0.0.1:" + servers[1].getAddress().getPort() + "/second"),
                    "getaddrinfo 0 1",
                    "status 200, /first, error 0",
                    "trusted 0 -67901, with the root 0",
                    "status 200, /second, error 0",
                    "status 0, , error -1202");
        } finally {
            for (HttpServer server : servers) {
                server.stop(0);
            }
        }
        assertEquals(2, agents.size());
        for (String agent : agents) {
            assertTrue(agent, agent.startsWith("network (unknown version) CFNetwork/") && agent.endsWith(" Darwin/" + SystemRelease.ofHost().kernel));
        }
    }

    /**
     * One of the App Store always has a sandbox, which can start no process.
     */
    @Test
    public void sandbox() throws IOException {
        check(run("sandboxed"),
                "sandbox 1, container 1",
                "environment com.github.unidbg.container, 0",
                "home 1",
                "temporary 1",
                "cache 1 1",
                "child 0");
        check(run("unsandboxed"),
                "sandbox 0, container 0",
                "environment (null), 0",
                "home 0",
                "temporary 0",
                "cache 1 1",
                "child 7");
    }

    /**
     * What the app writes into its bundle is for itself only.
     */
    @Test
    public void app() throws IOException {
        File app = new File(BINARIES, "Greeting.app"), note = new File(app, "Contents/Resources/note.txt");
        byte[] before = FileUtils.readFileToByteArray(note);
        String path = app.getAbsolutePath();
        check(run(builder(app), "changed"),
                "com.github.unidbg.greeting 1.2",
                path,
                path + "/Contents/Frameworks",
                "com.github.unidbg.greeter",
                "Hello, unidbg!",
                "a note",
                "changed");
        assertArrayEquals(before, FileUtils.readFileToByteArray(note));
    }

    /**
     * The image is unpacked, with the links in the framework and the mode of the program.
     */
    @Test
    public void diskImage() throws IOException {
        try (DarwinApp app = builder(new File(BINARIES, "images/hfs_lzfse.dmg")).open()) {
            File program = new File(app.load().getPath());
            assertTrue(program.canExecute());
            File framework = new File(program.getParentFile().getParentFile(), "Frameworks/Greeter.framework");
            assertEquals("Versions/Current/Greeter", Files.readSymbolicLink(new File(framework, "Greeter").toPath()).toString());
            assertEquals("Hello, disk!", app.callObjc("Greeter", "greet:", "disk"));
        }
    }

    /**
     * A library is found by each of its paths, as the links to it are only in the cache.
     */
    @Test
    public void paths() throws IOException {
        try (DarwinApp app = builder(new File(BINARIES, "heap")).setHostSystem().open()) {
            app.load();
            for (String path : new String[]{"/usr/lib/libnetwork.dylib", "/System/Library/Frameworks/Network.framework/Network",
                    "/System/Library/Frameworks/Network.framework/Versions/Current/Network"}) {
                assertEquals("/System/Library/Frameworks/Network.framework/Versions/A/Network", app.getEmulator().getMemory().dlopen(path).getPath());
            }
        }
    }

}
