package com.github.unidbg.art;

import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.frida.FridaVersion;
import org.apache.commons.io.FileUtils;
import org.apache.commons.io.IOUtils;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.junit.rules.Timeout;

import java.io.File;
import java.io.IOException;
import java.net.ServerSocket;
import java.util.concurrent.TimeUnit;
import java.util.zip.ZipFile;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeNotNull;
import static org.junit.Assume.assumeTrue;

/**
 * Scripts of Frida in src/test/resources/frida, which replace methods of the classes in src/test/native/guest. They need what
 * {@link ArtAppTest} does, and -Dtest.frida=true, as the gadget is downloaded for them. What needs a tool of Frida runs with
 * -Dtest.frida.client=/path/to/frida.
 */
public class FridaTest {

    private static final String SYSTEM = System.getProperty("test.system");
    private static final File APK = new File("src/test/resources/guest.apk");
    private static final String SCRIPTS = "src/test/resources/frida/";
    private static final String GUEST = "com/example/Guest";

    @Rule
    public final Timeout timeout = new Timeout(3, TimeUnit.MINUTES);

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    @Before
    public void setUp() {
        assumeNotNull(SYSTEM);
        assumeTrue(Boolean.getBoolean("test.frida"));
    }

    private static ArtApp open(File file) {
        return ArtApp.builder(file).setSystem(new File(SYSTEM)).addBackendFactory(new DynarmicFactory(true)).open();
    }

    private static void checkHooks(ArtApp app) {
        assertEquals("new, attached to com.example.guest", app.getApplication().getField("state:Ljava/lang/String;"));
        assertEquals(1065, (int) app.callStatic(GUEST, "add(II)I", 2, 3));
        assertEquals("checked text by checker", app.callStatic(GUEST, "checkInThread(Ljava/lang/String;)Ljava/lang/String;", "text"));
        assertEquals("caught hooked", app.callStatic(GUEST, "callCheck(Ljava/lang/String;)Ljava/lang/String;", "secret"));
        assertEquals("String text com.example.Guest$Late.collect(Guest.java:122)",
                app.callStatic("com/example/Guest$Late", "collect(Ljava/lang/String;)Ljava/lang/String;", "text")); // which moves objects
        assertEquals(1065, (int) app.callStatic(GUEST, "add(II)I", 2, 3));
    }

    @Test
    public void hooks() {
        try (ArtApp app = open(APK)) {
            app.loadFrida(new File(SCRIPTS, "hooks.js"));
            checkHooks(app);
        }
    }

    /**
     * What this version has for Java does not know the runtime of Android 16 yet.
     */
    @Test
    public void olderVersion() {
        try (ArtApp app = open(APK)) {
            app.setFridaVersion(FridaVersion.V16_7_19);
            IllegalStateException e = assertThrows(IllegalStateException.class, () -> app.loadFrida(new File(SCRIPTS, "hooks.js")));
            assertTrue(e.getMessage(), e.getMessage().startsWith("Frida failed to start: "));
        }
    }

    @Test
    public void features() {
        try (ArtApp app = open(APK)) {
            app.loadFrida(new File(SCRIPTS, "features.js"));
            app.findClass(GUEST).setStaticField("count:I", -1);
            app.runMessages(0, TimeUnit.MILLISECONDS);
            assertEquals(0, (int) app.findClass(GUEST).getStaticField("count:I"));
        }
    }

    /**
     * There is no application whose class loader a script could take.
     */
    @Test
    public void classes() throws IOException {
        File dex = folder.newFile("guest.dex");
        try (ZipFile apk = new ZipFile(APK)) {
            FileUtils.writeByteArrayToFile(dex, IOUtils.toByteArray(apk.getInputStream(apk.getEntry("classes.dex"))));
        }
        try (ArtApp app = open(dex)) {
            app.loadFrida(new File(SCRIPTS, "classes.js"));
            ArtObject provider = app.findClass("com/example/Provider$First").newObject("()V");
            assertEquals("First".length() + 1000, (int) provider.call("delete(Landroid/net/Uri;Ljava/lang/String;[Ljava/lang/String;)I", null, null, null));
            for (int i = 0; i < 3; i++) {
                String result = app.callStatic("com/example/Guest$Late", "collect(Ljava/lang/String;)Ljava/lang/String;", "text"); // moves objects while the hook is on the stack
                assertTrue(result, result.startsWith("hooked ") && result.endsWith("String text! com.example.Guest$Late.collect(Guest.java:122)"));
            }
        }
    }

    @Test
    public void tool() throws IOException, InterruptedException {
        String client = System.getProperty("test.frida.client");
        assumeNotNull(client);
        int port;
        try (ServerSocket socket = new ServerSocket(0)) {
            port = socket.getLocalPort();
        }
        try (ArtApp app = open(APK)) {
            Process process = new ProcessBuilder("sh", "-c", "sleep 15; exec \"$0\" \"$@\"", client, "-H", "127.0.0.1:" + port, "-f", "re.frida.Gadget",
                    "-l", SCRIPTS + "hooks.js", "-q", "-t", "3").redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.INHERIT).start();
            app.listenFrida(port);
            checkHooks(app);
            app.serveFrida();
            assertEquals(0, process.waitFor());
            assertEquals(65, (int) app.callStatic(GUEST, "add(II)I", 2, 3));
        }
    }

}
