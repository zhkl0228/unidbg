package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.sun.jna.Platform;
import org.apache.commons.io.FileUtils;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Paths;

import static org.junit.Assume.assumeFalse;

/**
 * What a file has besides its content, and the calls that take a path. The functions are in
 * src/test/native/android/filesystem.c, the numbers are what they return on Linux.
 */
public class FileSystemTest extends NativeLibraryTest {

    private boolean link;
    private Integer uid;

    public FileSystemTest() {
        super("filesystem");
    }

    @Override
    protected void configure(AndroidEmulator emulator) {
        if (uid != null) {
            ((AndroidSyscallHandler) emulator.getSyscallHandler()).setUser(emulator, uid);
        }
        if (link) {
            File file = new File(emulator.getFileSystem().getRootDir(), "data/local/tmp/link");
            try {
                FileUtils.forceMkdir(file.getParentFile());
                Files.deleteIfExists(file.toPath());
                Files.createSymbolicLink(file.toPath(), Paths.get("target"));
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
    }

    @Test
    public void fileMode() throws IOException {
        check(11111111, "file_mode");
    }

    @Test
    public void fileOwner() throws IOException {
        check(11111, "file_owner");
    }

    @Test
    public void fileNumber() throws IOException {
        check(111111, "file_number");
    }

    @Test
    public void directoryNumber() throws IOException {
        check(11111, "directory_number");
    }

    @Test
    public void fileBlocks() throws IOException {
        check(111, "file_blocks");
    }

    @Test
    public void fileTimes() throws IOException {
        check(11111111, "file_times");
    }

    @Test
    public void deleteErrors() throws IOException {
        check(111111, "delete_errors");
    }

    @Test
    public void createErrors() throws IOException {
        check(11111, "create_errors");
    }

    @Test
    public void renameErrors() throws IOException {
        check(11111111, "rename_errors");
    }

    @Test
    public void directoryCalls() throws IOException {
        check(111111111, "directory_calls");
    }

    @Test
    public void accessMode() throws IOException {
        check(1111, "access_mode");
    }

    @Test
    public void refusedByMode() throws IOException {
        uid = 10123;
        check(111111, "refused_by_mode");
    }

    @Test
    public void statusFlags() throws IOException {
        check(11111, "status_flags");
    }

    @Test
    public void emptyFile() throws IOException {
        check(11111, "empty_file");
    }

    @Test
    public void deleteNewFile() throws IOException {
        check(11111, "delete_new_file");
    }

    @Test
    public void mapAndRename() throws IOException {
        check(1111, "map_and_rename");
    }

    @Test
    public void allocateFile() throws IOException {
        check(111111, "allocate_file");
    }

    @Test
    public void largeFile() throws IOException {
        assumeFalse("The file would take all of its 5 GB there", Platform.isWindows());
        check(111111111, "large_file");
    }

    @Test
    public void readLink() throws IOException {
        assumeFalse("It takes a privilege to make a link there", Platform.isWindows());
        link = true;
        check(111111111, "read_link");
    }

    @Test
    public void processLinks() throws IOException {
        check(1111111, "process_links");
    }

    @Test
    public void threadNames() throws IOException {
        check(111111, "thread_names");
    }

    @Test
    public void processStat() throws IOException {
        check(1111, "process_stat");
    }

    @Test
    public void cpuAffinity() throws IOException {
        check(1111, "cpu_affinity");
    }

    @Test
    public void renameNoReplace() throws IOException {
        check(111, "rename_no_replace");
    }

    @Test
    public void deviceFile() throws IOException {
        check(11, "device_file");
    }
}
