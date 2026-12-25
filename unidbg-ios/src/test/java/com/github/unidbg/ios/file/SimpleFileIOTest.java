package com.github.unidbg.ios.file;

import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.ios.IOConstants;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

public class SimpleFileIOTest {

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    @Test
    public void truncate() throws IOException {
        File file = folder.newFile(), renamed = new File(folder.getRoot(), "renamed");
        SimpleFileIO io = new SimpleFileIO(IOConstants.O_RDWR, file, "/file");
        assertEquals(7, io.write("content".getBytes(StandardCharsets.UTF_8)));
        assertEquals(0, io.ftruncate(3));
        assertEquals(3, file.length());
        assertEquals(0, io.ftruncate(10));
        assertEquals(10, file.length());
        assertEquals(7, io.lseek(0, FileIO.SEEK_CUR));

        Files.move(file.toPath(), renamed.toPath());
        assertEquals(0, io.ftruncate(5));
        assertEquals(5, renamed.length());
        assertFalse(file.exists());
        io.close();
    }

}
