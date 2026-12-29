package com.github.unidbg.art;

import com.github.unidbg.firmware.FileStorage;
import com.github.unidbg.firmware.MemoryStorage;
import com.github.unidbg.firmware.Storage;
import com.github.unidbg.firmware.ZipArchive;
import org.apache.commons.io.FileUtils;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;

/**
 * The package with the tiny system that src/test/native/build_system_image.py makes.
 */
public class SystemImageTest {

    private static final String LONG_DIRECTORY = "a_directory_whose_name_is_long_enough_that_the_target_of_the_link_has_a_block";

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    private final File file = new File("src/test/resources/system_image.zip");

    private static Map<String, String> getFiles() {
        Map<String, String> files = new TreeMap<>();
        files.put("system/build.prop", "ro.build.id=TEST.1\nro.build.version.release=1.2\n");
        files.put("system/etc/hosts", "127.0.0.1 localhost\n");
        files.put("system/etc/" + LONG_DIRECTORY + "/target", "the target of a long link\n");
        files.put("system/fonts/Font.ttf", "a font");
        files.put("system/fonts/Other.ttf", "a font"); // a link
        files.put("system/framework/boot.jar", "classes");
        files.put("system/lib64/libc.so", "the C library"); // a link to a module
        files.put("system/lib64/libempty.so", "");
        StringBuilder holes = new StringBuilder();
        for (int i = 0; i < 10; i++) {
            while (holes.length() < i * 3 * 4096) {
                holes.append('\0');
            }
            holes.append(String.join("", Collections.nCopies(455, "block " + i + "\n")));
        }
        files.put("system/lib64/libholes.so", holes.toString());
        files.put("system/usr/long", "the target of a long link\n");
        files.put("system/usr/directory/icu/data.dat", "data of ICU");
        files.put("system/usr/directory/icu/link.dat", "data of ICU");
        for (int i = 0; i < 300; i++) {
            files.put(String.format("system/usr/share/zoneinfo/Zone%03d", i), "zone " + i);
        }
        files.put("apex/com.android.one/apex_manifest.pb", null);
        files.put("apex/com.android.one/etc/linker.config.pb", "\u001a");
        files.put("apex/com.android.one/lib64/libc.so", "the C library");
        files.put("apex/com.android.two/etc/icu/data.dat", "data of ICU");
        files.put("apex/com.android.two/etc/icu/link.dat", "data of ICU");
        files.put("apex/com.android.two/javalib/two.jar", "more classes");
        files.values().remove(null);
        return files;
    }

    private void unpack(Path directory) throws IOException {
        try (Storage storage = new FileStorage(file)) {
            SystemFiles.unpack(new ZipArchive(storage), directory, new File(folder.getRoot(), "image"));
        }
    }

    @Test
    public void files() throws IOException {
        Path directory = folder.newFolder().toPath();
        for (int i = 0; i < 2; i++) { // the second time over what an attempt before has left
            unpack(directory);
            Map<String, String> files = new TreeMap<>();
            for (Path path : listFiles(directory)) {
                files.put(directory.relativize(path).toString().replace(File.separatorChar, '/'), new String(Files.readAllBytes(path), StandardCharsets.UTF_8));
            }
            assertEquals(getFiles(), files);
        }
    }

    private static List<Path> listFiles(Path directory) throws IOException {
        try (Stream<Path> stream = Files.walk(directory)) {
            return stream.filter(Files::isRegularFile).collect(Collectors.toList());
        }
    }

    /**
     * Only a system of the enum can be used.
     */
    @Test
    public void testedVersions() throws IOException {
        checkRejected(file);
        File directory = folder.newFolder();
        FileUtils.writeStringToFile(new File(directory, "system/build.prop"), "ro.build.id=TEST.1\nro.build.version.release=1.2\n", StandardCharsets.UTF_8);
        checkRejected(directory);
        FileUtils.writeStringToFile(new File(directory, "system/build.prop"), "ro.build.id=BE2A.250530.026.D1\nro.build.version.release=16\n", StandardCharsets.UTF_8);
        assertEquals(directory, SystemImage.getFiles(directory));
    }

    private static void checkRejected(File file) {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> SystemImage.getFiles(file));
        assertEquals(file + " is Android 1.2 (TEST.1), and unidbg was only tested with " + Arrays.toString(SystemImage.values()), e.getMessage());
    }

    @Test
    public void otherFormats() {
        IOException disk = assertThrows(IOException.class, () -> new Ext4Volume(new EmulatorDisk(new MemoryStorage(new byte[4096])).openPartition("system")));
        assertEquals("No table of partitions: 0x0 in 4096 bytes", disk.getMessage());
        IOException volume = assertThrows(IOException.class, () -> new Ext4Volume(new MemoryStorage(new byte[4096])));
        assertEquals("Not the ext4 of a system image: signature 0x0, features 0x0 in 4096 bytes", volume.getMessage());
    }

    @Test
    public void partOfFile() throws IOException {
        try (Storage storage = new FileStorage(file)) {
            ZipArchive archive = new ZipArchive(storage);
            Storage disk = new MemoryStorage(archive.read(SystemImage.DIRECTORY + "system.img"));
            Ext4Volume volume = new Ext4Volume(new EmulatorDisk(disk).openPartition("system"));
            byte[] expected = getFiles().get("system/lib64/libholes.so").getBytes(StandardCharsets.UTF_8);
            try (Storage content = volume.open(volume.find("system/lib64/libholes.so"))) {
                assertEquals(expected.length, content.getLength());
                for (int position = 0; position + 5000 < expected.length; position += 1111) {
                    assertArrayEquals(Arrays.copyOfRange(expected, position, position + 5000), content.read(position, 5000).array());
                }
            }
        }
    }

}
