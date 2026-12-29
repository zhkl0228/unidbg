package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.linux.file.ByteArrayFileIO;
import com.github.unidbg.linux.file.MapsFileIO;
import org.apache.commons.io.FileUtils;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * What the guest reads from /proc/self/maps. The functions are in src/test/native/android/memory_map.c.
 */
public class ProcessMapsTest extends NativeLibraryTest {

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    public ProcessMapsTest() {
        super("memory_map");
    }

    @Test
    public void libraryMappings() throws IOException {
        check(111111, "library_mappings");
    }

    @Test
    public void zeroMemoryName() throws IOException {
        checkBeforeAndroid16(0, "zero_memory_name");
        checkAndroid16(1, "zero_memory_name");
    }

    @Test
    public void mappedFiles() throws IOException {
        check(11111111, "mapped_files");
    }

    @Test
    public void joinedMappings() throws IOException {
        check(1111, "joined_mappings");
    }

    @Test
    public void movedMappings() throws IOException {
        check(11, "moved_mappings");
    }

    @Test
    public void keptMapping() throws IOException {
        checkBeforeAndroid16(2, "kept_mapping");
        checkAndroid16(1111, "kept_mapping");
    }

    @Test
    public void longerMapping() throws IOException {
        check(1111, "longer_mapping");
    }

    @Test
    public void sharedMemory() throws IOException {
        check(11, "shared_memory");
    }

    @Test
    public void namedMemory() throws IOException {
        check(11111111, "named_memory");
    }

    @Test
    public void nameOfFileMemory() throws IOException {
        checkBeforeAndroid16(1, "name_of_file_memory");
        checkAndroid16(2, "name_of_file_memory");
    }

    /**
     * A file under the root directory cannot tell what is loaded here, so only an IOResolver replaces it.
     */
    @Test
    public void replacedByResolverOnly() throws IOException {
        byte[] withoutNames = "00001000-00002000 r--p 00000000 00:00 0\n".getBytes(StandardCharsets.US_ASCII);
        try (AndroidApp app = builder("memory_map", "arm64-v8a", new Unicorn2Factory(false)).setRootDir(folder.getRoot()).open()) {
            AndroidEmulator emulator = app.getEmulator();
            int pid = emulator.getPid();
            String[] paths = {"/proc/self/maps", "/proc/" + pid + "/maps", "/proc/self/task/" + pid + "/maps", "/proc/" + pid + "/task/" + pid + "/maps"};
            for (String path : paths) {
                FileUtils.writeByteArrayToFile(new File(folder.getRoot(), path), withoutNames);
            }
            app.load();
            assertEquals(111111, app.call("library_mappings").intValue());
            for (String path : paths) {
                assertTrue(path, emulator.getFileSystem().open(path, 0).io instanceof MapsFileIO);
            }

            app.addIOResolver((e, path, oflags) ->
                    "/proc/self/maps".equals(path) ? FileResult.success(new ByteArrayFileIO(oflags, path, withoutNames)) : null);
            assertEquals(-1, app.call("name_column").intValue());
        }
    }

    @Test
    public void heap() throws IOException {
        check(1, "heap");
    }

    @Test
    public void programBreak() throws IOException {
        check(1111111, "program_break");
    }

    @Test
    public void protectedStack() throws IOException {
        check(11111, "protected_stack");
    }

    @Test
    public void wantedAddresses() throws IOException {
        checkBeforeAndroid16(1121111, "wanted_addresses");
        checkAndroid16(1111111, "wanted_addresses");
    }

    /**
     * It depends on the size of a pointer of the kernel, not of the process.
     */
    @Test
    public void nameColumn() throws IOException {
        check64(73, "name_column");
        check32(73, "name_column", 23);
        check32(49, "name_column", 19);
    }

    /**
     * The kernel tells the stacks before Linux 4.5, the C library names them since.
     */
    @Test
    public void threadStack() throws IOException {
        checkBeforeAndroid16(111101, "thread_stack");
        checkAndroid16(121211, "thread_stack");
    }

}
