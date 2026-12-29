package com.github.unidbg.firmware;

import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Collections;
import java.util.Random;
import java.util.zip.ZipEntry;
import java.util.zip.ZipException;
import java.util.zip.ZipOutputStream;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * A large entry of an archive on a server, of which only the start is needed.
 */
public class ZipArchiveTest {

    private static final String NAME = "system.img";
    private static final int BLOCK_SIZE = 1 << 20;

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    private final byte[] content = new byte[8 * BLOCK_SIZE];
    private byte[] archive;
    private File file;

    @Before
    public void createArchive() throws IOException {
        new Random(1).nextBytes(content); // which does not get smaller
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        try (ZipOutputStream out = new ZipOutputStream(data)) {
            out.putNextEntry(new ZipEntry(NAME));
            out.write(content);
            out.putNextEntry(new ZipEntry("small"));
            out.write("small".getBytes(StandardCharsets.UTF_8));
        }
        archive = data.toByteArray();
        file = new File(folder.getRoot(), "image");
    }

    /**
     * Counts what a server would send.
     */
    private static final class Server implements Storage {

        private final Storage storage;
        private long sent;

        private Server(byte[] data) {
            this.storage = new MemoryStorage(data);
        }

        @Override
        public long getLength() {
            return storage.getLength();
        }

        @Override
        public ByteBuffer read(long position, int length) throws IOException {
            sent += length;
            return storage.read(position, length);
        }

        @Override
        public void close() {
        }

    }

    private static Storage open(Storage server, File file) throws IOException {
        ZipArchive archive = new ZipArchive(server);
        return archive.openUnpacked(archive.find(NAME), file);
    }

    private void check(Storage image, int position, int length) throws IOException {
        assertArrayEquals(Arrays.copyOfRange(content, position, position + length), image.read(position, length).array());
    }

    private File[] listFiles() {
        return folder.getRoot().listFiles();
    }

    @Test
    public void unpackedAsFarAsRead() throws IOException {
        Server server = new Server(archive);
        try (Storage image = open(server, file)) {
            assertEquals(content.length, image.getLength());
            check(image, 100, 1000);
            assertTrue(String.valueOf(server.sent), server.sent < 2.1 * BLOCK_SIZE);
            image.prepare(3 * BLOCK_SIZE);
            long sent = server.sent;
            assertTrue(String.valueOf(sent), sent < 4.1 * BLOCK_SIZE);
            check(image, 2 * BLOCK_SIZE - 10, BLOCK_SIZE);
            image.prepare(BLOCK_SIZE);
            assertEquals(sent, server.sent);
        }

        server = new Server(archive); // another attempt, which has what the first one has downloaded
        try (Storage image = open(server, file)) {
            check(image, 0, 2 * BLOCK_SIZE);
            assertTrue(String.valueOf(server.sent), server.sent < BLOCK_SIZE / 10);
            check(image, 0, content.length);
            assertTrue(String.valueOf(server.sent), server.sent < 5.1 * BLOCK_SIZE);
            check(image, 5, 10);
        }
        assertArrayEquals(new File[]{file}, listFiles());

        server = new Server(archive);
        try (Storage image = open(server, file)) {
            check(image, content.length - 10, 10);
            assertTrue(String.valueOf(server.sent), server.sent < BLOCK_SIZE / 10);
        }
        ZipArchive.deleteLocal(file);
        assertEquals(0, listFiles().length);
    }

    /**
     * Whatever is damaged, the next attempt begins from the start.
     */
    @Test
    public void damaged() throws IOException {
        checkDamaged(NAME.length() + 30 + 5 * BLOCK_SIZE); // a byte that is not compressed
        checkDamaged(NAME.length() + 30); // the kind of the first block
    }

    private void checkDamaged(int offset) throws IOException {
        byte[] damaged = archive.clone();
        damaged[offset] = (byte) ~damaged[offset];
        try (Storage image = open(new Server(damaged), file)) {
            assertThrows(ZipException.class, () -> image.prepare(content.length));
        }
        assertEquals(0, listFiles().length);
        try (Storage image = open(new Server(archive), file)) {
            check(image, 0, content.length);
        }
        ZipArchive.deleteLocal(file);
    }

    /**
     * A module of Android has zeros behind its end, which are a comment.
     */
    @Test
    public void comment() throws IOException {
        for (int size : new int[]{1, 21, 22, 4095}) {
            byte[] data = Arrays.copyOf(archive, archive.length + size);
            data[archive.length - 2] = (byte) size;
            data[archive.length - 1] = (byte) (size >> 8);
            assertEquals("small", new String(new ZipArchive(new MemoryStorage(data)).read("small"), StandardCharsets.UTF_8));
            data[archive.length - 2]--;
            IOException e = assertThrows(IOException.class, () -> new ZipArchive(new MemoryStorage(data)));
            assertTrue(e.getMessage(), e.getMessage().startsWith("Not a ZIP file, or not all of it"));
        }
        IOException e = assertThrows(IOException.class, () -> new ZipArchive(new MemoryStorage(new byte[10_000])));
        assertTrue(e.getMessage(), e.getMessage().endsWith(String.join("", Collections.nCopies(22, "00"))));
    }

}
