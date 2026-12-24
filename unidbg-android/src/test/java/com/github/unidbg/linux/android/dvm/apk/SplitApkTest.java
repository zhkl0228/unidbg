package com.github.unidbg.linux.android.dvm.apk;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.spi.LibraryFile;
import org.apache.commons.io.FileUtils;
import org.apache.commons.io.IOUtils;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Enumeration;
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

    /** The manifest and the resource table of one of the samples, with files that have their path as content. */
    private File createApk(String name, String sample, String... paths) throws IOException {
        File file = folder.newFile(name);
        try (ZipFile zip = new ZipFile(ApkManifestTest.getApk(sample)); ZipOutputStream out = new ZipOutputStream(FileUtils.openOutputStream(file))) {
            for (Enumeration<? extends ZipEntry> entries = zip.entries(); entries.hasMoreElements(); ) {
                ZipEntry entry = entries.nextElement();
                out.putNextEntry(new ZipEntry(entry.getName()));
                IOUtils.copy(zip.getInputStream(entry), out);
            }
            for (String path : paths) {
                out.putNextEntry(new ZipEntry(path));
                out.write(path.getBytes(StandardCharsets.UTF_8));
            }
        }
        return file;
    }

}
