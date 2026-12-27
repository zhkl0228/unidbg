package com.github.unidbg.linux.android.dvm.apk;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.spi.LibraryFile;
import org.apache.commons.io.FileUtils;
import org.apache.commons.io.IOUtils;
import org.apache.commons.io.output.CountingOutputStream;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;

/** An app that comes as several APKs, made from the samples of {@link ApkManifestTest}. */
public class SplitApkTest {

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    @Test
    public void splits64() throws IOException {
        checkSplits(AndroidEmulatorBuilder.for64Bit(), "arm64-v8a", "arm64");
    }

    @Test
    public void splits32() throws IOException {
        checkSplits(AndroidEmulatorBuilder.for32Bit(), "armeabi-v7a", "arm");
    }

    private void checkSplits(AndroidEmulatorBuilder builder, String abi, String dir) throws IOException {
        File base = createApk("base.apk", "no_resources", "assets/base.txt");
        createApk("split_config." + abi.replace('-', '_') + ".apk", "no_resources", "lib/" + abi + "/libfirst.so");
        createApk("split_feature.config." + abi.replace('-', '_') + ".apk", "no_resources", "lib/" + abi + "/libsecond.so", "assets/feature.txt");
        createApk("another_app.apk", "with_resources", "lib/" + abi + "/libanother.so");
        createApk("another_version.apk", "no_version", "lib/" + abi + "/libversion.so");
        FileUtils.writeStringToFile(folder.newFile("broken.apk"), "not an APK", StandardCharsets.UTF_8);

        try (AndroidEmulator emulator = builder.addBackendFactory(new Unicorn2Factory(false)).build()) {
            VM vm = emulator.createDalvikVM(base);
            LibraryFile first = vm.findLibrary("libfirst.so");
            assertEquals("/data/app/com.github.unidbg.noresources-1/lib/" + dir + "/libfirst.so", first.getPath());
            assertNotNull(vm.findLibrary("libsecond.so"));
            assertEquals("libsecond.so", first.resolveLibrary(emulator, "libsecond.so").getName()); // as a needed library
            assertNull(first.resolveLibrary(emulator, "libc.so"));
            assertNull(vm.findLibrary("libanother.so"));
            assertNull(vm.findLibrary("libversion.so"));

            assertArrayEquals("assets/base.txt".getBytes(StandardCharsets.UTF_8), vm.openAsset("base.txt"));
            assertArrayEquals("assets/feature.txt".getBytes(StandardCharsets.UTF_8), vm.openAsset("feature.txt"));
            assertNull(vm.openAsset("missing.txt"));
        }
    }

    @Test
    public void list() throws IOException {
        String[] files = {"lib/x86/libb.so", "lib/x86/liba.so", "lib/x86/more/libc.so", "library"};
        File dir = folder.newFolder("unpacked");
        for (String file : files) {
            FileUtils.writeStringToFile(new File(dir, file), file, StandardCharsets.UTF_8);
        }
        for (Apk apk : new Apk[]{ApkFactory.createApk(createApk("list.apk", "no_resources", files)), ApkFactory.createApk(dir)}) {
            assertEquals(Collections.singletonList("x86"), apk.list("lib"));
            assertEquals(Arrays.asList("liba.so", "libb.so", "more"), apk.list("lib/x86"));
            assertEquals(Collections.emptyList(), apk.list("lib/arm64-v8a"));
        }
    }

    /** The function is in src/test/native/android/dynamic_libraries.c */
    @Test
    public void librariesOfNativeCode() throws IOException {
        for (boolean is64Bit : new boolean[]{true, false}) {
            String libs = "lib/" + (is64Bit ? "arm64-v8a/" : "armeabi-v7a/");
            Map<String, byte[]> files = new LinkedHashMap<>();
            for (String name : new String[]{"libdynamic_libraries.so", "libplugin.so", "libplugin_user.so"}) {
                files.put(libs + name, FileUtils.readFileToByteArray(new File("src/test/native/android/libs/" + libs.substring("lib/".length()) + name)));
            }
            File apk = createApk("app" + (is64Bit ? "64" : "32") + ".apk", "no_resources", files);
            for (BackendFactory factory : TestBackends.of(is64Bit)) {
                AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
                try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
                    emulator.getMemory().setLibraryResolver(new AndroidResolver(23));
                    Module module = emulator.createDalvikVM(apk).loadLibrary("dynamic_libraries", true).getModule();
                    assertEquals(11111, module.callFunction(emulator, "of_app").intValue());
                }
            }
        }
    }

    private File createApk(String name, String sample, String... paths) throws IOException {
        Map<String, byte[]> files = new LinkedHashMap<>();
        for (String path : paths) {
            files.put(path, path.getBytes(StandardCharsets.UTF_8));
        }
        return createApk(name, sample, files);
    }

    private File createApk(String name, String sample, Map<String, byte[]> files) throws IOException {
        return create(folder.newFile(name), sample, files);
    }

    private static final int PAGE = 0x4000; // of the systems with the larger ones
    private static final int LOCAL_HEADER_SIZE = 30;

    /**
     * The manifest and the resource table of one of the samples, with more files. Libraries are as an APK has them that the
     * system does not unpack: not compressed, and at the start of a page.
     */
    public static File create(File file, String sample, Map<String, byte[]> files) throws IOException {
        try (ZipFile zip = new ZipFile(ApkManifestTest.getApk(sample)); CountingOutputStream counter = new CountingOutputStream(FileUtils.openOutputStream(file)); ZipOutputStream out = new ZipOutputStream(counter)) {
            for (Enumeration<? extends ZipEntry> entries = zip.entries(); entries.hasMoreElements(); ) {
                ZipEntry entry = entries.nextElement();
                out.putNextEntry(new ZipEntry(entry.getName()));
                IOUtils.copy(zip.getInputStream(entry), out);
            }
            for (Map.Entry<String, byte[]> added : files.entrySet()) {
                ZipEntry entry = new ZipEntry(added.getKey());
                if (entry.getName().endsWith(".so")) {
                    out.closeEntry();
                    store(entry, added.getValue(), counter.getByteCount());
                }
                out.putNextEntry(entry);
                out.write(added.getValue());
            }
        }
        return file;
    }

    private static void store(ZipEntry entry, byte[] content, long offset) {
        CRC32 crc = new CRC32();
        crc.update(content);
        entry.setMethod(ZipEntry.STORED);
        entry.setSize(content.length);
        entry.setCrc(crc.getValue());
        entry.setExtra(new byte[2 * PAGE - (int) ((offset + LOCAL_HEADER_SIZE + entry.getName().length()) % PAGE)]);
    }

}
