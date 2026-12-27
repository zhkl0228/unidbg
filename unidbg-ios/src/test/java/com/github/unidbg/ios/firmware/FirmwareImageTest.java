package com.github.unidbg.ios.firmware;

import com.sun.net.httpserver.HttpServer;
import org.apache.commons.io.FileUtils;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * An IPSW with the tiny system image that src/test/native/build_system_image.sh makes.
 */
public class FirmwareImageTest {

    private static final int NOISE_SIZE = 96000;

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    private File ipsw;

    @Before
    public void createIpsw() throws IOException {
        ipsw = folder.newFile("test.ipsw");
        byte[] image = Files.readAllBytes(new File("src/test/resources/example_binaries/system.dmg").toPath());
        CRC32 crc = new CRC32();
        crc.update(image);
        ZipEntry entry = new ZipEntry("system.dmg");
        entry.setMethod(ZipEntry.STORED);
        entry.setSize(image.length);
        entry.setCrc(crc.getValue());
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(ipsw.toPath()))) {
            out.putNextEntry(new ZipEntry("BuildManifest.plist"));
            out.write(("<plist version=\"1.0\"><dict><key>ProductVersion</key><string>1.2.3</string><key>ProductBuildVersion</key><string>4A5</string>"
                    + "<key>BuildIdentities</key><array><dict><key>Manifest</key><dict><key>OS</key><dict><key>Info</key><dict><key>Path</key><string>system.dmg</string>"
                    + "</dict></dict></dict></dict></array></dict></plist>").getBytes(StandardCharsets.UTF_8));
            out.putNextEntry(entry);
            out.write(image);
        }
    }

    @Test
    public void files() throws Exception {
        try (Storage storage = new FileStorage(ipsw)) {
            checkFiles(storage);
        }
    }

    @Test
    public void download() throws Exception {
        byte[] content = Files.readAllBytes(ipsw.toPath());
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            if (exchange.getRequestMethod().equals("HEAD")) {
                exchange.getResponseHeaders().set("Content-Length", String.valueOf(content.length));
                exchange.sendResponseHeaders(200, -1);
            } else {
                String[] range = exchange.getRequestHeaders().getFirst("Range").substring("bytes=".length()).split("-");
                byte[] part = Arrays.copyOfRange(content, Integer.parseInt(range[0]), Integer.parseInt(range[1]) + 1);
                exchange.sendResponseHeaders(206, part.length);
                exchange.getResponseBody().write(part);
            }
            exchange.close();
        });
        server.start();
        try (Storage storage = new HttpStorage(new URL("http", InetAddress.getLoopbackAddress().getHostAddress(), server.getAddress().getPort(), "/test.ipsw"))) {
            checkFiles(storage);
        } finally {
            server.stop(0);
        }
    }

    private static void checkFiles(Storage storage) throws Exception {
        Ipsw ipsw = new Ipsw(storage);
        assertEquals("1.2.3", ipsw.getVersion());
        assertEquals("4A5", ipsw.getBuild());
        ApfsVolume volume = new ApfsVolume(ipsw.openSystem());
        assertTrue(volume.list(volume.find("")).containsAll(Arrays.asList("broken", "folder", "large.txt", "link", "small.txt")));
        assertEquals(new HashSet<>(Arrays.asList("absolute", "empty.txt", "inner", "plain.txt")), new HashSet<>(volume.list(volume.find("folder"))));

        assertArrayEquals("plain\n".getBytes(StandardCharsets.UTF_8), read(volume, "folder/plain.txt"));
        ByteArrayOutputStream rest = new ByteArrayOutputStream();
        volume.write(volume.find("folder/plain.txt"), 2, rest, () -> {
        });
        assertEquals("ain\n", rest.toString());
        assertArrayEquals(new byte[0], read(volume, "folder/empty.txt"));
        assertArrayEquals("deep\n".getBytes(StandardCharsets.UTF_8), read(volume, "/folder/inner/deep.txt"));
        assertArrayEquals("plain\n".getBytes(StandardCharsets.UTF_8), read(volume, "link"));
        assertArrayEquals("deep\n".getBytes(StandardCharsets.UTF_8), read(volume, "folder/absolute/deep.txt"));
        assertArrayEquals("plain\n".getBytes(StandardCharsets.UTF_8), read(volume, "folder/inner/up"));
        assertNull(volume.find("broken"));
        assertNull(volume.find("folder/nothing"));

        assertArrayEquals(repeat("packed into the attribute\n", 40), read(volume, "small.txt"));
        ByteArrayOutputStream large = new ByteArrayOutputStream();
        large.write(repeat("packed into the resource fork\n", 5000));
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        for (int i = 0; i < NOISE_SIZE / digest.getDigestLength(); i++) {
            large.write(digest.digest(String.valueOf(i).getBytes(StandardCharsets.UTF_8)));
        }
        large.write(repeat("the last block\n", 1000));
        assertTrue(volume.plan(volume.find("large.txt"), 0) > 0);
        assertTrue(volume.getPlannedSize() >= 0);
        assertArrayEquals(large.toByteArray(), read(volume, "large.txt"));
        assertEquals(0, volume.getPlannedSize());
    }

    private static byte[] repeat(String text, int count) {
        return String.join("", Collections.nCopies(count, text)).getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] read(ApfsVolume volume, String path) throws IOException {
        ApfsVolume.Inode file = volume.find(path);
        assertFalse(path, file.isDirectory());
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        volume.write(file, 0, out, () -> {
        });
        assertEquals(path, volume.getSize(file), out.size());
        return out.toByteArray();
    }

    /**
     * Only those of the enum can be set.
     */
    @Test
    public void testedVersions() throws IOException {
        checkRejected(ipsw);
        File directory = folder.newFolder();
        FileUtils.writeStringToFile(new File(directory, "System/Library/CoreServices/SystemVersion.plist"),
                "<plist version=\"1.0\"><dict><key>ProductVersion</key><string>1.2.3</string><key>ProductBuildVersion</key><string>4A5</string></dict></plist>", StandardCharsets.UTF_8);
        checkRejected(directory);
    }

    private static void checkRejected(File file) {
        try {
            Firmware.getFiles(file);
            fail();
        } catch (IllegalArgumentException e) {
            assertEquals(file + " is iOS 1.2.3 (4A5), and unidbg was only tested with [iOS 12.5.8 (16H88)]", e.getMessage());
        }
    }

    @Test
    public void damaged() throws Exception {
        byte[] content = Files.readAllBytes(ipsw.toPath());
        Files.write(ipsw.toPath(), Arrays.copyOf(content, content.length - 100));
        try (Storage storage = new FileStorage(ipsw)) {
            new Ipsw(storage);
            fail();
        } catch (IOException e) {
            assertTrue(e.getMessage(), e.getMessage().startsWith("Not the ZIP file of a firmware"));
        }
    }

}
