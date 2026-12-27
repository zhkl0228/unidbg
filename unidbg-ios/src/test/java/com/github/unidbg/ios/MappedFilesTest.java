package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.ios.DarwinFileIO;
import org.apache.commons.io.FileUtils;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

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
    Emulator<DarwinFileIO> createEmulator(BackendFactory factory) {
        return DarwinEmulatorBuilder.for64Bit().addBackendFactory(factory).setRootDir(folder.getRoot()).build();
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

}
