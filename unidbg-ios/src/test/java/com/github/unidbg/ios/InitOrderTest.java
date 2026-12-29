package com.github.unidbg.ios;

import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import org.apache.commons.io.FileUtils;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.Assert.assertEquals;

/**
 * In which order images are initialized, and where the libraries that they need are found. The functions are in
 * src/test/native/init_order.m.
 */
public class InitOrderTest extends AbstractNativeTest {

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    public InitOrderTest() {
        super("libinit_order.dylib");
    }

    @Test
    public void library() throws IOException {
        check("init_order", "init_order_weak", "init_order_linked_upward");
    }

    /** A strong symbol that no library has: a device does not load the library. */
    @Test
    public void unbound() throws IOException {
        for (boolean forceCallInit : new boolean[]{false, true}) {
            for (BackendFactory factory : backendFactories()) {
                String fileName = "libinit_order_unbound.dylib";
                try (DarwinApp app = open(fileName, factory)) {
                    Module module = app.getEmulator().getMemory().load(new File(BINARIES, fileName), forceCallInit);
                    assertEquals(forceCallInit ? "unbound load, unbound, " : "unbound load, ", app.call(module, "init_order_events").getString());
                }
            }
        }
    }

    /** What the configurator does with the program comes before all initializers. */
    @Test
    public void ipa() throws IOException {
        File ipa = folder.newFile("test.ipa");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(ipa.toPath()))) {
            String info = "<plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>init_order</string>" +
                    "<key>CFBundleIdentifier</key><string>com.github.unidbg.test</string><key>CFBundleVersion</key><string>1</string></dict></plist>";
            add(zip, "Info.plist", info.getBytes(StandardCharsets.UTF_8));
            add(zip, "init_order", "init_order/init_order");
            for (String library : new String[]{"libinit_order_needed.dylib", "libinit_order_upward.dylib", "inner/libinit_order_inner.dylib"}) {
                add(zip, "Frameworks/" + library, "init_order/" + library);
            }
        }
        for (BackendFactory factory : backendFactories()) {
            try (DarwinApp app = DarwinApp.builder(ipa).setRootDir(folder.newFolder()).addBackendFactory(factory).open()) {
                app.load(executable -> assertEquals("", app.call(executable, "init_order_events").getString()));
                for (String name : new String[]{"init_order", "init_order_weak", "init_order_linked_upward"}) {
                    assertEquals(name, 0, app.call(name).intValue());
                }
            }
        }
    }

    private static void add(ZipOutputStream zip, String name, String binary) throws IOException {
        add(zip, name, FileUtils.readFileToByteArray(new File(BINARIES, binary)));
    }

    private static void add(ZipOutputStream zip, String name, byte[] data) throws IOException {
        zip.putNextEntry(new ZipEntry("Payload/Test.app/" + name));
        zip.write(data);
        zip.closeEntry();
    }

}
