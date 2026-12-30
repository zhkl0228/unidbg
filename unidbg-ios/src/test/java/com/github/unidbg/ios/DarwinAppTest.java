package com.github.unidbg.ios;

import com.github.unidbg.CallResult;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.file.ByteArrayFileIO;
import com.github.unidbg.ios.firmware.AppImage;
import com.github.unidbg.ios.struct.objc.ObjcClass;
import com.github.unidbg.ios.struct.objc.ObjcObject;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import org.apache.commons.io.FileUtils;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeFalse;

/**
 * What {@link DarwinApp} finds out and sets up. The functions are in src/test/native/app.m
 */
public class DarwinAppTest {

    private static final File BINARIES = new File("src/test/resources/example_binaries/app");

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    private static class Handler extends ARM64SyscallHandler {
        Handler(SvcMemory svcMemory) {
            super(svcMemory);
        }
        @Override
        protected String getHwMachine() {
            return "iPhone14,5";
        }
    }

    private interface Check {
        void check(DarwinApp app) throws IOException;
    }

    private void check(File file, Check check) throws IOException {
        for (BackendFactory factory : AbstractNativeTest.backendFactories()) {
            try (DarwinApp app = DarwinApp.builder(file).addBackendFactory(factory).setRootDir(folder.newFolder()).setSyscallHandler(Handler::new).addEnv("APP_TEST=a=b").open()) {
                app.setSystemVersion("16.6");
                app.addIOResolver((emulator, path, oflags) -> "/private/var/app.txt".equals(path) ?
                        FileResult.<DarwinFileIO>success(new ByteArrayFileIO(oflags, path, "from Java".getBytes(StandardCharsets.UTF_8))) : null);
                check.check(app);
            }
        }
    }

    /** Before anything of the target runs, which finds out whether this did. */
    private static Module load(DarwinApp app) {
        return app.load(target -> {
            Symbol mapped = target.findSymbolByName("_app_mapped");
            UnidbgPointer.pointer(app.getEmulator(), mapped.getAddress()).setInt(0, 1);
        });
    }

    private static void call(DarwinApp app, Module module, String name, Object... args) {
        Emulator<DarwinFileIO> emulator = app.getEmulator();
        assertEquals(name + " on " + emulator.getBackend().getClass().getSimpleName(), 0, module.callFunction(emulator, "_" + name, args).intValue());
    }

    private File createIpa() throws IOException {
        File ipa = folder.newFile("App.ipa");
        writeIpa(ipa, "App");
        return ipa;
    }

    static void writeIpa(File ipa, String executable) throws IOException {
        String info = "<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>App</string>" +
                "<key>CFBundleIdentifier</key><string>com.github.unidbg.app</string><key>CFBundleVersion</key><string>1</string></dict></plist>";
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(ipa.toPath()))) {
            add(zip, "Info.plist", info.getBytes(StandardCharsets.UTF_8));
            add(zip, "App", FileUtils.readFileToByteArray(new File(BINARIES, executable)));
            add(zip, "data.txt", "of the app".getBytes(StandardCharsets.UTF_8));
        }
    }

    private static void add(ZipOutputStream zip, String name, byte[] data) throws IOException {
        zip.putNextEntry(new ZipEntry("Payload/An App-1 程序.app/" + name));
        zip.write(data);
        zip.closeEntry();
    }

    @Test
    public void ipa() throws IOException {
        check(createIpa(), app -> {
            assertNull(app.getIpa());
            Module module = load(app);
            call(app, module, "app_environment");
            call(app, module, "app_bundle");
            app.getIpa().setModel("iPhone of the test");
            app.getIpa().setCallFinishLaunchingWithOptions(true);
            assertEquals(7, app.run());
            call(app, module, "app_launched");
            assertEquals("AppDelegate", app.getObjC().getClass("AppDelegate").getName());
            assertThrows(IllegalArgumentException.class, () -> app.run("-v"));
            assertThrows(IllegalStateException.class, () -> load(app));
        });
    }

    @Test
    public void library() throws IOException {
        check(new File(BINARIES, "libapp.dylib"), app -> {
            Module module = load(app);
            call(app, module, "app_environment");
            call(app, module, "app_file", "libapp.dylib");
        });
    }

    @Test
    public void program() throws IOException {
        check(new File(BINARIES, "program"), app -> {
            Module module = load(app);
            call(app, module, "app_environment");
            call(app, module, "app_file", "program");
            assertEquals(32, app.run("-v", "a.txt"));
            assertEquals(5, app.run("exit"));
            assertEquals(6, app.run("thread"));
            IllegalStateException failure = assertThrows(IllegalStateException.class, () -> app.run("crash"));
            assertNotNull(failure.getCause());
            assertEquals(5, app.run("exit"));
        });
    }

    private static void checkCalls(DarwinApp app) {
        byte[] bytes = {1, 2, (byte) 200}, large = new byte[0x20000];
        large[large.length - 1] = 5;
        assertEquals(3 + 0x100000000L + 1 + 4 + 1 + 203, app.call("mixed", 3, 0x100000000L, true, "text", bytes, bytes.length, null).longValue());
        assertArrayEquals(new byte[]{2, 3, (byte) 201}, bytes);
        assertEquals(5, app.call("mixed", 0, 0L, false, "", large, large.length, large).intValue());
        assertEquals(1, large[0]);
        assertEquals(6, large[large.length - 1]);
        assertEquals(4.5, app.call("scale", 1.75, 2f, 1).doubleValue(), 0);
        assertEquals(1.25f, app.call("half", 2.5f).floatValue(), 0);
        CallResult greeting = app.call("greeting", "J\u00f6rg");
        assertEquals("Hello, J\u00f6rg", greeting.getString());
        assertArrayEquals("Hello".getBytes(StandardCharsets.UTF_8), greeting.getBytes(5));
        CallResult nothing = app.call("greeting", (Object) null);
        assertNull(nothing.getPointer());
        assertNull(nothing.getString());
        Module module = app.getModule();
        long offset = module.findSymbolByName("_greeting", false).getAddress() - module.base;
        assertEquals("Hello, you", app.call(offset, "you").getString());
        assertEquals("Hello, you", app.call(module, offset, "you").getString());
        assertEquals(7, app.call("strlen", "library").intValue()); // of what the module needs

        String message = assertThrows(IllegalArgumentException.class, () -> app.call("no_such_function")).getMessage();
        assertTrue(message, message.contains("no_such_function"));
        IllegalStateException failure = assertThrows(IllegalStateException.class, () -> app.call("crash"));
        assertTrue(failure.getMessage(), failure.getMessage().startsWith("crash failed: ") && failure.getCause() != null);
        failure = assertThrows(IllegalStateException.class, () -> app.call("end_in_thread", 9));
        assertEquals("end_in_thread ended the process with status 9", failure.getMessage());
        assertEquals("Hello, again", app.call("greeting", "again").getString());
    }

    @Test
    public void calls() throws IOException {
        check(new File(BINARIES, "libapp.dylib"), app -> {
            assertThrows(IllegalStateException.class, app::getModule);
            app.load();
            checkCalls(app);
        });
    }

    private static final String CALLS = "AppCalls";

    @Test
    public void objcCalls() throws IOException {
        check(new File(BINARIES, "libapp.dylib"), app -> {
            app.load();
            assertEquals("J\u00f6rg data 3", app.callObjc(CALLS, "join:with:times:", "J\u00f6rg", "data".getBytes(StandardCharsets.UTF_8), 3L));
            assertArrayEquals(new byte[]{1, 0, 2}, app.<byte[]>callObjc(CALLS, "data:", (Object) new byte[]{1, 0, 2}));
            assertArrayEquals(new byte[0], app.<byte[]>callObjc(CALLS, "data:", (Object) new byte[0]));
            assertNull(app.callObjc(CALLS, "same:", (Object) null));
            assertEquals("", app.callObjc(CALLS, "same:", ""));

            assertEquals(-5 + 300 + 70000 + 0x100000000L + 1.25 + 2.125 + 1, (Object) app.callObjc(CALLS, "char:short:int:long:float:double:flag:", -5, 300, 70000, 0x100000000L, 1.25, 2.125f, true));
            assertEquals(1.25f, (Object) app.callObjc(CALLS, "half:", 2.5));
            boolean not = app.callObjc(CALLS, "not:", true);
            assertFalse(not);
            assertEquals(-128, (Object) app.callObjc(CALLS, "nextChar:", 127));
            assertEquals(200, (Object) app.callObjc(CALLS, "byte"));
            assertEquals(-32768, (Object) app.callObjc(CALLS, "nextShort:", 32767));
            assertEquals(60000, (Object) app.callObjc(CALLS, "unsignedShort"));
            assertEquals(4000000000L, (Object) app.callObjc(CALLS, "unsignedInt"));
            assertEquals(-1L, (Object) app.callObjc(CALLS, "nextLong:", -2L));

            assertEquals("string", app.callObjc(CALLS, "after:", "a string"));
            assertNull(app.callObjc(CALLS, "after:", (Object) null));
            byte[] buffer = new byte[3];
            assertNull(app.callObjc(CALLS, "fill:length:", buffer, 2));
            assertArrayEquals(new byte[]{7, 7, 0}, buffer);
            ObjcClass calls = app.getObjC().getClass(CALLS);
            ObjcObject object = app.callObjc(CALLS, "make:", 3);
            assertEquals(calls.getPointer(), app.<ObjcObject>callObjc(CALLS, "classOf:", object).getPointer());
            assertEquals("AppCalls make:", app.callObjc(CALLS, "name:of:", "make:", calls));
            assertEquals(6, (Object) app.callObjc(CALLS, "call:with:", app.getObjC().newBlock((emulator, block) -> block.getIntArg(1) * 2), 3));

            assertEquals(3, (Object) object.invoke("number")); // it is still there
            assertEquals(0, (Object) app.callObjc(CALLS, "deallocated"));
            app.callObjc(CALLS, "makeTemporary");
            assertEquals(1, (Object) app.callObjc(CALLS, "deallocated")); // and others are gone

            String message = assertThrows(IllegalArgumentException.class, () -> object.invoke("missing:", 1)).getMessage();
            assertEquals("There is no -[AppCalls missing:]", message);
            message = assertThrows(IllegalArgumentException.class, () -> app.callObjc(CALLS, "missing")).getMessage();
            assertEquals("There is no +[AppCalls missing]", message);
            assertThrows(IllegalArgumentException.class, () -> app.callObjc(CALLS, "not:"));
            assertThrows(IllegalArgumentException.class, () -> app.callObjc(CALLS, "same:", 5));
            message = assertThrows(UnsupportedOperationException.class, () -> app.callObjc(CALLS, "rectangle")).getMessage();
            assertTrue(message, message.contains("+[AppCalls rectangle]") && message.contains("{CGRect="));
            IllegalStateException failure = assertThrows(IllegalStateException.class, () -> app.callObjc(CALLS, "raise:", "the reason"));
            assertTrue(failure.getMessage(), failure.getMessage().startsWith("+[AppCalls raise:] failed") && failure.getMessage().contains("abort()"));
            assertEquals("still", app.callObjc(CALLS, "same:", "still"));
        });
    }

    @Test
    public void rootDir() throws IOException {
        try (DarwinApp app = DarwinApp.open(createIpa()); DarwinApp another = DarwinApp.open(new File(BINARIES, "libapp.dylib"))) {
            File root = app.getEmulator().getFileSystem().getRootDir().getParentFile(), anotherRoot = another.getEmulator().getFileSystem().getRootDir();
            assertEquals("com.github.unidbg.app", root.getName());
            assertEquals("libapp.dylib", anotherRoot.getName());
            assertEquals(root.getParentFile(), anotherRoot.getParentFile());
        }
    }

    @Test
    public void processName() throws IOException {
        File ipa = createIpa();
        assertThrows(IllegalArgumentException.class, () -> DarwinApp.builder(ipa).setProcessName("App").open());
        try (DarwinApp app = DarwinApp.builder(new File(BINARIES, "libapp.dylib")).setProcessName("Another").open()) {
            call(app, app.load(), "app_file", "Another");
        }
    }

    /** The one that was opened is what others need by its install name, and is not loaded once more from elsewhere. */
    @Test
    public void installName() throws IOException {
        File substrate = new File(BINARIES.getParentFile(), "libsubstrate.dylib"), copy = folder.newFile("CydiaSubstrate");
        FileUtils.copyFile(substrate, copy);
        check(substrate, app -> {
            Module module = app.load();
            assertEquals("/vendor/lib/libsubstrate.dylib", module.getPath());
            assertSame(module, app.getEmulator().getMemory().load(copy));
        });
    }

    /**
     * An app of macOS has the libraries of iOS where there are none of a Mac, or when it is not to have those. What it writes into
     * its bundle is for itself only.
     */
    @Test
    public void macApp() throws IOException {
        File macos = new File(BINARIES.getParentFile(), "macos"), bundle = new File(macos, "Greeting.app"), note = new File(bundle, "Contents/Resources/note.txt");
        File image = new File(macos, "images/hfs_lzfse.dmg");
        byte[] before = FileUtils.readFileToByteArray(note);
        AppImage.getApp(image); // which tells on the console that it unpacks it
        for (File file : new File[]{bundle, image}) {
            for (BackendFactory factory : AbstractNativeTest.backendFactories()) {
                PrintStream out = System.out;
                ByteArrayOutputStream buffer = new ByteArrayOutputStream();
                System.setOut(new PrintStream(buffer, true, "UTF-8"));
                try (DarwinApp app = DarwinApp.builder(file).setHostSystem(false).addBackendFactory(factory).setRootDir(folder.newFolder()).open()) {
                    assertEquals(0, app.run("changed"));
                    assertEquals("/Applications/Greeting.app/Contents/MacOS/Greeting", app.getModule().getPath());
                    assertEquals("Hello, disk!", app.callObjc("Greeter", "greet:", "disk"));
                } finally {
                    System.setOut(out);
                }
                assertEquals("com.github.unidbg.greeting 1.2\n/Applications/Greeting.app\n/Applications/Greeting.app/Contents/Frameworks\n" +
                        "com.github.unidbg.greeter\nHello, unidbg!\na note\nchanged\n", new String(buffer.toByteArray(), StandardCharsets.UTF_8));
            }
        }
        assertArrayEquals(before, FileUtils.readFileToByteArray(note));
    }

    /**
     * What asks for the libraries of the Mac runs on any other machine too.
     */
    @Test
    public void hostSystemElsewhere() throws IOException {
        assumeFalse("the libraries of the Mac are there", HostSystem.isUsable());
        File app = new File(BINARIES.getParentFile(), "macos/Greeting.app");
        try (DarwinApp greeting = DarwinApp.builder(app).setHostSystem().setRootDir(folder.newFolder()).open()) {
            greeting.load();
            assertEquals("Hello, server!", greeting.callObjc("Greeter", "greet:", "server"));
        }
        try (DarwinApp library = DarwinApp.builder(new File(BINARIES.getParentFile(), "libarguments_pointers.dylib")).setHostSystem().setRootDir(folder.newFolder()).open()) {
            assertEquals("libarguments_pointers.dylib", new File(library.load().getPath()).getName());
        }
    }

    /**
     * What an app of macOS asks for with <code>@available</code> is there when the version of iOS that came with that macOS has it.
     */
    @Test
    public void versionsOfMac() throws IOException {
        for (String version : new String[]{"7.1", "17.4"}) {
            try (DarwinApp app = DarwinApp.builder(new File(BINARIES.getParentFile(), "macos/Greeting.app")).setHostSystem(false).setRootDir(folder.newFolder()).open()) {
                app.setSystemVersion(version);
                app.load();
                long check = app.call("dlsym", (long) Dyld.RTLD_DEFAULT, "_availability_version_check").longValue();
                int newer = version.equals("17.4") ? 1 : 0;
                assertEquals(newer, Module.emulateFunction(app.getEmulator(), check, 1, new byte[]{Dyld64.PLATFORM_MACOS, 0, 0, 0, 0, 4, 14, 0}).intValue());
                assertEquals(0, Module.emulateFunction(app.getEmulator(), check, 1, new byte[]{Dyld64.PLATFORM_MACOS, 0, 0, 0, 0, 5, 14, 0}).intValue());
                assertEquals(newer, Module.emulateFunction(app.getEmulator(), check, 1, new byte[]{Dyld64.PLATFORM_IOS, 0, 0, 0, 0, 0, 17, 0}).intValue());
            }
        }
    }

}
