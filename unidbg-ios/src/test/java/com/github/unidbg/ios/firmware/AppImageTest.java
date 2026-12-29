package com.github.unidbg.ios.firmware;

import com.github.unidbg.firmware.FileStorage;
import com.github.unidbg.firmware.Storage;
import org.apache.commons.codec.digest.DigestUtils;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.Map;
import java.util.TreeMap;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * Disk images with an app, which src/test/native/build_disk_images.sh makes with the tools of macOS.
 */
public class AppImageTest {

    private static final String FRAMEWORK = "/Greeting.app/Contents/Frameworks/Greeter.framework/";

    private static File getImage(String name) {
        return new File("src/test/resources/example_binaries/macos/images/" + name + ".dmg");
    }

    /**
     * Each of them has the same app, on another file system, in another table of partitions, or with another compression.
     */
    @Test
    public void formats() throws IOException {
        for (String name : new String[]{"hfs_zlib", "hfs_bzip2", "hfs_lzfse", "hfs_lzma", "hfsx", "partition_map", "no_partitions", "apfs_zlib", "apfs_lzma"}) {
            assertTrue(name, AppImage.isImage(getImage(name)));
            Map<String, String> files = read(name);
            assertEquals(name, "link /Applications", files.get("/Applications"));
            assertEquals(name, "program d3e97c17226325df60ee20d4ddd836461c649329", files.get(FRAMEWORK + "Versions/A/Greeter"));
            assertEquals(name, "link Versions/Current/Greeter", files.get(FRAMEWORK + "Greeter"));
            assertEquals(name, "link A", files.get(FRAMEWORK + "Versions/Current"));
            assertEquals(name, "program 51758700b6c44e5c10dfb523657266cc22e487d3", files.get("/Greeting.app/Contents/MacOS/Greeting"));
            assertEquals(name, "file ed1453d11f0d0e3a28914abed576c4425c3a1b69", files.get("/Greeting.app/Contents/Resources/note.txt"));
            assertEquals(name, 11, files.keySet().stream().filter(path -> path.startsWith("/Greeting.app/")).count());
        }
    }

    /**
     * A file with two names, and names that HFS Plus has in another form.
     */
    @Test
    public void names() throws IOException {
        Map<String, String> files = read("names");
        files.keySet().removeIf(path -> !path.startsWith("/Names.app/"));
        Map<String, String> expected = new TreeMap<>();
        expected.put("/Names.app/Contents/a:b.txt", "file " + DigestUtils.sha1Hex("colon\n"));
        expected.put("/Names.app/Contents/e\u0301.txt", "file " + DigestUtils.sha1Hex("accent\n"));
        expected.put("/Names.app/Contents/one.txt", "file " + DigestUtils.sha1Hex("one\n"));
        expected.put("/Names.app/Contents/two.txt", "file " + DigestUtils.sha1Hex("one\n"));
        assertEquals(expected, files);
    }

    @Test
    public void otherFile() {
        File file = new File("src/test/resources/example_binaries/macos/foundation");
        assertFalse(AppImage.isImage(file));
        assertThrows(UncheckedIOException.class, () -> AppImage.getApp(file));
    }

    /**
     * @return what each file is, by its path
     */
    private static Map<String, String> read(String name) throws IOException {
        Map<String, String> files = new TreeMap<>();
        try (Storage storage = new FileStorage(getImage(name))) {
            read(Volume.open(new DiskImage(storage)).getRoot(), "", files);
        }
        return files;
    }

    private static void read(VolumeFile file, String path, Map<String, String> files) throws IOException {
        if (file.isLink()) {
            files.put(path, "link " + file.readLink());
        } else if (file.isDirectory()) {
            for (String name : file.list()) {
                read(file.getEntry(name), path + "/" + name, files);
            }
        } else {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            file.write(0, out, () -> {
            });
            assertEquals(file.getSize(), out.size());
            files.put(path, (file.isExecutable() ? "program " : "file ") + DigestUtils.sha1Hex(out.toByteArray()));
        }
    }

}
