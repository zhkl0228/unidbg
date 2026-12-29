package com.github.unidbg.ios.firmware;

import com.github.unidbg.firmware.FileStorage;
import com.github.unidbg.firmware.HttpStorage;
import com.github.unidbg.firmware.Storage;
import com.sun.net.httpserver.HttpServer;
import org.apache.commons.io.FileUtils;
import org.apache.commons.io.IOUtils;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.tukaani.xz.LZMA2Options;
import org.tukaani.xz.XZ;
import org.tukaani.xz.XZOutputStream;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URL;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import java.util.zip.CRC32;
import java.util.zip.GZIPInputStream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipException;
import java.util.zip.ZipOutputStream;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * An IPSW with the tiny system image that src/test/native/build_system_image.sh makes, and packages of updates.
 */
public class FirmwareImageTest {

    private static final int BLOCK_SIZE = 0x10000; // of a file that the file system has packed

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    private File ipsw;

    @Before
    public void createIpsw() throws IOException {
        createIpsw(ZipEntry.STORED, "system.dmg");
    }

    private void createIpsw(int method, String imageName) throws IOException {
        byte[] image = Files.readAllBytes(getBinary(imageName).toPath());
        try (ZipOutputStream out = createIpsw(describeImage("OS", "system.dmg"))) {
            write(out, "system.dmg", image, method);
        }
    }

    private static String describeImage(String name, String path) {
        return "<key>" + name + "</key><dict><key>Info</key><dict><key>Path</key><string>" + path + "</string></dict></dict>";
    }

    /**
     * @param images as the manifest has them
     */
    private ZipOutputStream createIpsw(String images) throws IOException {
        ipsw = new File(folder.getRoot(), "test.ipsw");
        ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(ipsw.toPath()));
        out.putNextEntry(new ZipEntry("BuildManifest.plist"));
        out.write(("<plist version=\"1.0\"><dict><key>ProductVersion</key><string>1.2.3</string><key>ProductBuildVersion</key><string>4A5</string>"
                + "<key>BuildIdentities</key><array><dict><key>Manifest</key><dict>" + images + "</dict></dict></array></dict></plist>").getBytes(StandardCharsets.UTF_8));
        return out;
    }

    private static void write(ZipOutputStream out, String name, byte[] content, int method) throws IOException {
        CRC32 crc = new CRC32();
        crc.update(content);
        ZipEntry entry = new ZipEntry(name);
        entry.setMethod(method);
        entry.setSize(content.length);
        entry.setCrc(crc.getValue());
        out.putNextEntry(entry);
        out.write(content);
    }

    private static File getBinary(String name) {
        return new File("src/test/resources/example_binaries", name);
    }

    @Test
    public void files() throws Exception {
        try (Storage storage = new FileStorage(ipsw)) {
            checkFiles(storage);
        }
        createIpsw(ZipEntry.STORED, "system_lzfse.dmg"); // as since iOS 13
        try (Storage storage = new FileStorage(ipsw)) {
            checkFiles(storage);
        }
        assertFalse(getImage().exists());
        createIpsw(ZipEntry.DEFLATED, "system.dmg"); // as before iOS 11.3
        try (Storage storage = new FileStorage(ipsw)) {
            checkFiles(storage);
        }
        assertTrue(getImage().exists());
    }

    /**
     * As since iOS 14, whose files have more than 4 GB: the end does not have the place of the directory, but that of a record before
     * it, which does. Since iOS 13 an entry has its sizes and its offset in an extra field.
     */
    @Test
    public void largeFile() throws Exception {
        ByteBuffer content = ByteBuffer.wrap(Files.readAllBytes(ipsw.toPath())).order(ByteOrder.LITTLE_ENDIAN);
        int end = content.capacity() - 22, start = content.getInt(end + 16);
        ByteBuffer large = ByteBuffer.allocate(content.capacity() + 1000).order(ByteOrder.LITTLE_ENDIAN);
        large.put(content.array(), 0, start);
        for (int entry = start; entry < end; ) {
            int nameSize = content.getShort(entry + 28), extraSize = content.getShort(entry + 30);
            int copied = large.position();
            large.put(content.array(), entry, 46 + nameSize);
            large.putInt(copied + 20, -1).putInt(copied + 24, -1).putInt(copied + 42, -1).putShort(copied + 30, (short) (extraSize + 28));
            large.put(content.array(), entry + 46 + nameSize, extraSize);
            large.putShort((short) 1).putShort((short) 24).putLong(content.getInt(entry + 24)).putLong(content.getInt(entry + 20)).putLong(content.getInt(entry + 42));
            entry += 46 + nameSize + extraSize;
        }
        int record = large.position(), entries = content.getShort(end + 10), size = record - start;
        large.putInt(0x06064b50).putLong(44).putShort((short) 45).putShort((short) 45).putInt(0).putInt(0).putLong(entries).putLong(entries).putLong(size).putLong(start);
        large.putInt(0x07064b50).putInt(0).putLong(record).putInt(1);
        large.put(content.array(), end, 22).putInt(large.position() - 10, size).putInt(large.position() - 6, -1);
        Files.write(ipsw.toPath(), Arrays.copyOf(large.array(), large.position()));
        try (Storage storage = new FileStorage(ipsw)) {
            checkFiles(storage);
        }
    }

    private File getImage() {
        return new File(folder.getRoot(), "test.dmg");
    }

    @Test
    public void download() throws Exception {
        download(content -> {
            try (Storage storage = open()) {
                checkFiles(storage);
            }
        });
    }

    /**
     * An image that is compressed as a whole is downloaded first, which goes on where it was interrupted.
     */
    @Test
    public void downloadCompressed() throws Exception {
        createIpsw(ZipEntry.DEFLATED, "system.dmg");
        File packed = new File(getImage().getPath() + ".deflated");
        download(content -> {
            int start = indexOf(content, "system.dmg") + "system.dmg".length(); // of the first header, which has nothing behind the name
            Files.write(packed.toPath(), Arrays.copyOfRange(content, start, start + 1000));
            try (Storage storage = open()) {
                checkFiles(storage);
            }
            assertFalse(packed.exists());

            Files.delete(getImage().toPath());
            Files.write(packed.toPath(), new byte[1000]); // so it does not fit
            try (Storage storage = open()) {
                assertThrows(ZipException.class, () -> openIpsw(storage).openImage(Ipsw.SYSTEM, getImage()));
                assertFalse(packed.exists() || getImage().exists());
                checkFiles(storage);
            }
        });
    }

    private static int indexOf(byte[] content, String text) {
        return new String(content, StandardCharsets.ISO_8859_1).indexOf(text);
    }

    private interface Content {
        void accept(byte[] content) throws Exception;
    }

    private URL url;

    private Storage open() throws IOException {
        return new HttpStorage(url);
    }

    private void download(Content test) throws Exception {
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
        url = new URL("http", InetAddress.getLoopbackAddress().getHostAddress(), server.getAddress().getPort(), "/test.ipsw");
        try {
            test.accept(content);
        } finally {
            server.stop(0);
        }
    }

    private static Ipsw openIpsw(Storage storage) throws IOException {
        return (Ipsw) SystemPackage.open(storage);
    }

    private void checkFiles(Storage storage) throws Exception {
        Ipsw ipsw = openIpsw(storage);
        assertEquals("1.2.3", ipsw.getVersion());
        assertEquals("4A5", ipsw.getBuild());
        try (Storage system = ipsw.openImage(Ipsw.SYSTEM, getImage())) {
            ApfsVolume volume = new ApfsVolume(new DiskImage(system));
            checkFiles(volume);
            assertArrayEquals(repeat("packed into the attribute\n", 40), read(volume, "small.txt"));
            assertArrayEquals("not packed\n".getBytes(StandardCharsets.UTF_8), read(volume, "raw.txt"));
        }
    }

    /**
     * As since iOS 16: the libraries are in an image of their own, which is no more than a container of APFS, whose volume is sealed.
     */
    @Test
    public void cryptex() throws Exception {
        try (InputStream in = new GZIPInputStream(Files.newInputStream(getBinary("cryptex.dmg.gz").toPath()));
             ZipOutputStream out = createIpsw(describeImage("OS", "system.dmg") + describeImage("Cryptex1,SystemOS", "cryptex.dmg"))) {
            write(out, "system.dmg", Files.readAllBytes(getBinary("system.dmg").toPath()), ZipEntry.STORED);
            write(out, "cryptex.dmg", IOUtils.toByteArray(in), ZipEntry.DEFLATED);
        }
        Path directory = folder.newFolder().toPath();
        try (Storage storage = new FileStorage(ipsw)) {
            openIpsw(storage).copy(directory, getImage(), "Unpacking");
        }
        Map<String, String> expected = new TreeMap<>();
        expected.put("System/Library/CoreServices/SystemVersion.plist", "system");
        expected.put("System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64", "cache");
        expected.put("System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64.01", "cache.01");
        expected.put("usr/lib/system.dylib", "system");
        expected.put("usr/lib/cryptex.dylib", "cryptex");
        Map<String, String> actual = new TreeMap<>();
        for (Path file : listFiles(directory)) {
            actual.put(directory.relativize(file).toString().replace(File.separatorChar, '/'), new String(Files.readAllBytes(file), StandardCharsets.UTF_8));
        }
        assertEquals(expected, actual);
        try (Storage storage = new FileStorage(getImage())) {
            checkFiles(new ApfsVolume(new DiskImage(storage)));
        }
    }

    /**
     * As since iOS 18: such a container in an archive that is packed and encrypted block by block, with the key for it at an address.
     */
    @Test
    public void encrypted() throws Exception {
        createIpsw(ZipEntry.STORED, "encrypted.dmg.aea");
        try (Storage storage = new FileStorage(ipsw)) {
            checkEncrypted(storage);
        }
        assertFalse(getImage().exists());
        download(content -> {
            try (Storage storage = open()) {
                checkEncrypted(storage);
            }
        });

        byte[] content = Files.readAllBytes(ipsw.toPath());
        content[indexOf(content, "encrypted_image.pem") + 1000]++; // among the sizes of the blocks
        Files.write(ipsw.toPath(), content);
        try (Storage storage = new FileStorage(ipsw)) {
            assertThrows(IOException.class, () -> openIpsw(storage).openImage(Ipsw.SYSTEM, getImage()));
        }
    }

    private void checkEncrypted(Storage storage) throws Exception {
        try (Storage image = openIpsw(storage).openImage(Ipsw.SYSTEM, getImage())) {
            assertEquals(3 << 20, image.getLength());
            long stored = image.getStoredSize(0, 3 << 20);
            assertTrue(stored > 0 && stored < getBinary("encrypted.dmg.aea").length());
            checkFiles(new ApfsVolume(new DiskImage(image)));
        }
    }

    private static List<Path> listFiles(Path directory) throws IOException {
        try (Stream<Path> stream = Files.walk(directory)) {
            return stream.filter(Files::isRegularFile).collect(Collectors.toList());
        }
    }

    private static void checkFiles(ApfsVolume volume) throws Exception {
        assertTrue(volume.list(volume.find("")).containsAll(Arrays.asList("bitmap.txt", "broken", "folder", "large.txt", "link")));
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

        ByteArrayOutputStream large = new ByteArrayOutputStream();
        large.write(repeat("packed into the resource fork\n", 5000));
        writeNoise(96000, large);
        large.write(repeat("the last block\n", 1000));
        assertTrue(volume.plan(volume.find("large.txt"), 0) > 0);
        assertTrue(volume.getPlannedSize() >= 0);
        assertArrayEquals(large.toByteArray(), read(volume, "large.txt"));
        assertEquals(0, volume.getPlannedSize());

        ByteArrayOutputStream bitmap = new ByteArrayOutputStream();
        for (long i = 0; bitmap.size() < BLOCK_SIZE; i++) {
            byte[] line = ("line " + i * i + "\n").getBytes(StandardCharsets.UTF_8);
            bitmap.write(line, 0, Math.min(line.length, BLOCK_SIZE - bitmap.size()));
        }
        writeNoise(BLOCK_SIZE, bitmap);
        bitmap.write(repeat("the last block\n", 1000));
        assertArrayEquals(bitmap.toByteArray(), read(volume, "bitmap.txt"));
    }

    private static void writeNoise(int size, OutputStream out) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        for (int i = 0; i < size / digest.getDigestLength(); i++) {
            out.write(digest.digest(String.valueOf(i).getBytes(StandardCharsets.UTF_8)));
        }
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

    private static final byte[] VERSION = "version".getBytes(StandardCharsets.UTF_8);
    private static final byte[] TIME_ZONE = new byte[]{1, 2, 3};
    private static final byte[] ICU_DATA = repeat("the data of ICU\n", 1000); // in several chunks

    private static Map<String, byte[]> getSystemFiles() {
        Map<String, byte[]> files = new LinkedHashMap<>();
        files.put("System/Library/CoreServices/SystemVersion.plist", VERSION);
        files.put("System/Library/CoreServices/SystemVersion.plist.other", VERSION);
        files.put("private/etc/empty", new byte[0]);
        files.put("usr/libexec/other", new byte[5000]);
        files.put("usr/share/icu/icudt.dat", ICU_DATA);
        files.put("usr/share/zoneinfo.default/Africa/Abidjan", TIME_ZONE);
        return files;
    }

    private static Map<String, byte[]> getUnpackedFiles() {
        Map<String, byte[]> files = new TreeMap<>();
        files.put("System/Library/CoreServices/SystemVersion.plist", VERSION);
        files.put("etc/empty", new byte[0]);
        files.put("usr/share/icu/icudt.dat", ICU_DATA);
        files.put("var/db/icu/icudt.dat", ICU_DATA);
        for (String path : new String[]{"usr/share/zoneinfo.default", "usr/share/zoneinfo", "var/db/timezone/zoneinfo"}) {
            files.put(path + "/Africa/Abidjan", TIME_ZONE);
            files.put(path + "/Africa/Bamako", TIME_ZONE);
        }
        return files;
    }

    private void createUpdate(Map<String, byte[]> entries) throws IOException {
        ipsw = new File(folder.getRoot(), "update.zip");
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(ipsw.toPath()))) {
            out.putNextEntry(new ZipEntry("Info.plist"));
            out.write(("<plist version=\"1.0\"><dict><key>MobileAssetProperties</key><dict><key>OSVersion</key><string>1.2.3</string><key>Build</key><string>4A5</string>"
                    + "</dict></dict></plist>").getBytes(StandardCharsets.UTF_8));
            for (Map.Entry<String, byte[]> each : entries.entrySet()) {
                write(out, each.getKey(), each.getValue(), each.getKey().endsWith("/payload") ? ZipEntry.STORED : ZipEntry.DEFLATED);
            }
        }
    }

    private void checkUpdate(Storage storage, Path directory) throws IOException {
        SystemPackage update = SystemPackage.open(storage);
        assertEquals("1.2.3", update.getVersion());
        assertEquals("4A5", update.getBuild());
        update.copy(directory, getImage(), "Unpacking");
        Map<String, byte[]> expected = getUnpackedFiles();
        for (Path path : listFiles(directory)) {
            String name = directory.relativize(path).toString().replace(File.separatorChar, '/');
            assertArrayEquals(name, expected.remove(name), Files.readAllBytes(path));
        }
        assertEquals(Collections.emptySet(), expected.keySet());
    }

    /**
     * As for iOS 7, which has each file in the ZIP file.
     */
    @Test
    public void updateOfFiles() throws Exception {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("AssetData/payload/replace/usr/", new byte[0]);
        getSystemFiles().forEach((name, content) -> entries.put("AssetData/payload/replace/" + name, content));
        entries.put("AssetData/payload/replace/usr/share/zoneinfo.default/Africa/Bamako", TIME_ZONE);
        createUpdate(entries);
        Path directory = folder.newFolder().toPath();
        try (Storage storage = new FileStorage(ipsw)) {
            checkUpdate(storage, directory);
        }
        Files.write(directory.resolve("var/db/icu/icudt.dat"), new byte[10]); // as after an interruption
        download(content -> {
            try (Storage storage = open()) {
                checkUpdate(storage, directory);
                checkUpdate(storage, folder.newFolder().toPath());
            }
        });
        assertFalse(getImage().exists());
    }

    /**
     * As for iOS 8 and 9, which have all files in a payload, but a hard link only in a list.
     */
    @Test
    public void updateWithPayload() throws Exception {
        Map<String, byte[]> entries = new LinkedHashMap<>();
        entries.put("AssetData/payloadv2/payload", createPayload());
        entries.put("AssetData/payloadv2/links.txt", "=usr/libexec/a\n+usr/libexec/b\n=usr/share/zoneinfo.default/Africa/Abidjan\n+usr/share/zoneinfo.default/Africa/Bamako\n".getBytes(StandardCharsets.UTF_8));
        createUpdate(entries);
        try (Storage storage = new FileStorage(ipsw)) {
            checkUpdate(storage, folder.newFolder().toPath());
        }
        assertFalse(getImage().exists());
        download(content -> {
            byte[] payload = createPayload();
            Files.write(getImage().toPath(), Arrays.copyOf(payload, payload.length / 2)); // which another attempt has left
            try (Storage storage = open()) {
                checkUpdate(storage, folder.newFolder().toPath());
            }
            assertArrayEquals(payload, Files.readAllBytes(getImage().toPath()));

            Files.write(getImage().toPath(), new byte[payload.length / 2]); // so it does not fit
            try (Storage storage = open()) {
                assertThrows(ZipException.class, () -> SystemPackage.open(storage).copy(folder.newFolder().toPath(), getImage(), "Unpacking"));
                assertFalse(getImage().exists());
            }
        });
    }

    private static byte[] createPayload() throws IOException {
        ByteArrayOutputStream files = new ByteArrayOutputStream();
        DataOutputStream out = new DataOutputStream(files);
        write(out, 0x1002, "usr", new byte[0]);
        write(out, 0x1003, "usr/share/zoneinfo", "/var/db/timezone/zoneinfo".getBytes(StandardCharsets.UTF_8));
        for (Map.Entry<String, byte[]> file : getSystemFiles().entrySet()) {
            write(out, 0x1001, file.getKey(), file.getValue());
        }
        ByteArrayOutputStream payload = new ByteArrayOutputStream();
        int chunkSize = files.size() / 5; // so the last one is as large as the others, or very small
        out = new DataOutputStream(payload);
        out.writeBytes("pbzx");
        out.writeLong(chunkSize);
        for (int start = 0; start < files.size(); start += chunkSize) {
            byte[] chunk = Arrays.copyOfRange(files.toByteArray(), start, Math.min(start + chunkSize, files.size()));
            ByteArrayOutputStream packed = new ByteArrayOutputStream();
            try (XZOutputStream xz = new XZOutputStream(packed, new LZMA2Options(), XZ.CHECK_NONE)) {
                xz.write(chunk);
            }
            out.writeLong(chunk.length);
            out.writeLong(packed.size());
            packed.writeTo(out);
        }
        return payload.toByteArray();
    }

    private static void write(DataOutputStream out, int kind, String name, byte[] content) throws IOException {
        byte[] bytes = name.getBytes(StandardCharsets.UTF_8);
        out.writeShort(kind);
        out.writeLong(content.length);
        out.writeLong(1471910400); // the time
        out.writeInt(0); // flags
        out.writeShort(bytes.length);
        out.writeShort(0); // user
        out.writeShort(0); // group
        out.writeShort(0644);
        out.write(bytes);
        out.write(content);
    }

    /**
     * Only those of the enum can be set.
     */
    @Test
    public void testedVersions() throws IOException {
        checkRejected(ipsw);
        createUpdate(Collections.emptyMap());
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
            assertEquals(file + " is iOS 1.2.3 (4A5), and unidbg was only tested with " + Arrays.toString(Firmware.values()), e.getMessage());
        }
    }

    @Test
    public void damaged() throws Exception {
        byte[] content = Files.readAllBytes(ipsw.toPath());
        Files.write(ipsw.toPath(), Arrays.copyOf(content, content.length - 100));
        try (Storage storage = new FileStorage(ipsw)) {
            SystemPackage.open(storage);
            fail();
        } catch (IOException e) {
            assertTrue(e.getMessage(), e.getMessage().startsWith("Not a ZIP file, or not all of it"));
        }
    }

}
