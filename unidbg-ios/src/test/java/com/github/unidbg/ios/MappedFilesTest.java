package com.github.unidbg.ios;

import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.pointer.UnidbgPointer;
import org.apache.commons.io.FileUtils;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import unicorn.UnicornConst;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Random;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

/**
 * Files that the guest maps, whose memory is that of the file with MAP_SHARED.
 */
public class MappedFilesTest extends AbstractNativeTest {

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    public MappedFilesTest() {
        super("libmapped_files.dylib");
    }

    @Override
    void configure(DarwinApp.Builder builder, BackendFactory factory) {
        builder.setRootDir(folder.getRoot());
    }

    @Test
    public void sharedMemory() throws IOException {
        check("shared_memory", "without_descriptor", "part_of_mapping");
    }

    @Test
    public void errors() throws IOException {
        check("mapping_errors");
    }

    @Test
    public void closeEmulator() throws IOException {
        check("left_mapping");
        assertEquals("01new56789", FileUtils.readFileToString(new File(folder.getRoot(), "tmp/unidbg_mapped"), StandardCharsets.UTF_8));
    }

    /**
     * The content of a large file is copied in parts.
     */
    @Test
    public void largeFile() throws IOException {
        byte[] content = new byte[0xc0005];
        new Random(1).nextBytes(content);
        FileUtils.writeByteArrayToFile(new File(folder.getRoot(), "tmp/large"), content);
        try (DarwinApp app = open(libraryName, new Unicorn2Factory(false))) {
            app.load();
            int fd = app.call("open", "/tmp/large", IOConstants.O_RDONLY).intValue();
            for (int offset : new int[]{0, 0x4000}) {
                for (int length : new int[]{0x40000, 0x80000, content.length - offset}) {
                    UnidbgPointer pointer = app.call("mmap", 0, length, UnicornConst.UC_PROT_READ, MachO.MAP_PRIVATE, fd, offset).getPointer();
                    assertArrayEquals(Arrays.copyOfRange(content, offset, offset + length), pointer.getByteArray(0, length));
                    assertEquals(0, app.call("munmap", pointer, length).intValue());
                }
            }
        }
    }

}
