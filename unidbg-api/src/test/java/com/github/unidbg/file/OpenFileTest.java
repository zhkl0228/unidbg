package com.github.unidbg.file;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class OpenFileTest {

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    private interface Opener {
        OpenFile open(File file, String mode) throws IOException;
    }

    /**
     * What this host gets, and what Windows gets.
     */
    private static final Opener[] OPENERS = {OpenFile::open, OpenFile.Channel::new};

    private File create(String content) throws IOException {
        File file = folder.newFile();
        Files.write(file.toPath(), content.getBytes(StandardCharsets.UTF_8));
        return file;
    }

    private static String content(File file) throws IOException {
        return new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8);
    }

    private static String read(OpenFile file, int length) throws IOException {
        byte[] data = new byte[length + 1];
        int read = file.read(data, 1, length);
        return read == -1 ? null : new String(data, 1, read, StandardCharsets.UTF_8);
    }

    private static void write(OpenFile file, String data) throws IOException {
        file.write(("<" + data + ">").getBytes(StandardCharsets.UTF_8), 1, data.length());
    }

    @Test
    public void readAndWrite() throws IOException {
        for (Opener opener : OPENERS) {
            File file = create("content");
            try (OpenFile open = opener.open(file, "rws")) {
                assertEquals("con", read(open, 3));
                write(open, "TE");
                assertEquals(5, open.getFilePointer());
                assertEquals("nt", read(open, 10));
                assertNull(read(open, 10));
                assertEquals(7, open.length());

                open.seek(9);
                write(open, "far");
                byte[] data = new byte[6];
                open.readFully(data, 0, 6, 6);
                assertArrayEquals(new byte[]{'t', 0, 0, 'f', 'a', 'r'}, data);
                assertThrows(EOFException.class, () -> open.readFully(new byte[7], 0, 7, 6));
                open.write(new byte[]{'<', 'F', '>'}, 1, 1, 9);
                assertEquals(1, open.read(data, 5, 1, 9));
                assertEquals('F', data[5]);
                assertEquals(12, open.getFilePointer());
                assertThrows(IOException.class, () -> open.seek(-1));
            }
            try (OpenFile open = opener.open(file, "r")) {
                assertEquals("conTE", read(open, 5));
            }
            assertThrows(IOException.class, () -> opener.open(new File(folder.getRoot(), "missing"), "r"));
        }
    }

    @Test
    public void share() throws IOException {
        for (Opener opener : OPENERS) {
            OpenFile open = opener.open(create("content"), "r"), shared = open.share();
            open.close();
            assertEquals("con", read(shared, 3));
            shared.close();
            assertThrows(IOException.class, () -> read(shared, 3));
        }
    }

    @Test
    public void setLength() throws IOException {
        for (Opener opener : OPENERS) {
            File file = create("content");
            try (OpenFile open = opener.open(file, "rw")) {
                open.seek(5);
                open.setLength(3);
                assertEquals("con", content(file));
                assertEquals(5, open.getFilePointer());
                assertNull(read(open, 1));
                open.setLength(6);
                assertEquals("con\0\0\0", content(file));
                assertEquals("\0", read(open, 10));
                open.setLength(6);
                assertEquals(6, open.length());
            }
        }
    }

    @Test
    public void renameAndDelete() throws IOException {
        for (Opener opener : OPENERS) {
            File file = create("renamed"), target = create("replaced");
            try (OpenFile open = opener.open(file, "rws"); OpenFile replaced = opener.open(target, "rws")) {
                Files.move(file.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING);
                write(open, "RE");
                assertEquals("REnamed", content(target));
                assertEquals("replaced", read(replaced, 10));

                assertTrue(target.delete());
                assertFalse(target.exists());
                assertEquals("named", read(open, 10));
                assertEquals(7, open.length());
            }
        }
    }

    @Test
    public void interruptedThread() throws IOException {
        for (Opener opener : OPENERS) {
            try (OpenFile open = opener.open(create("content"), "rws")) {
                Thread.currentThread().interrupt();
                assertEquals("con", read(open, 3));
                write(open, "TE");
                open.setLength(6);
                assertEquals(6, open.length());
                assertTrue(Thread.interrupted());
                assertEquals("n", read(open, 10));
            } finally {
                Thread.interrupted(); // the next test has the same thread
            }
        }
    }

}
