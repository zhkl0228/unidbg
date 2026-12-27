package com.github.unidbg.linux;

import com.sun.jna.Platform;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.util.Arrays;
import java.util.Objects;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assume.assumeFalse;

/**
 * Calls that programs make themselves, or that only newer C libraries have a function for. The functions are in
 * src/test/native/android/file_calls.c, the numbers are what they return on Linux.
 */
public class FileCallsTest extends NativeLibraryTest {

    public FileCallsTest() {
        super("file_calls");
    }

    @Test
    public void sendFile() throws IOException {
        check(1111111, "send_file");
    }

    @Test
    public void copyRange() throws IOException {
        check(11111, "copy_range");
    }

    @Test
    public void vectors() throws IOException {
        check(1111, "vectors");
    }

    @Test
    public void vectorsWithFlags() throws IOException {
        check(1111, "vectors_with_flags");
    }

    @Test
    public void fileAdvice() throws IOException {
        check(11111, "file_advice");
    }

    @Test
    public void extendedStatus() throws IOException {
        assumeFalse("It takes a privilege to make a symbolic link there", Platform.isWindows());
        check(1111111, "extended_status");
    }

    @Test
    public void accessWithFlags() throws IOException {
        assumeFalse("It takes a privilege to make a symbolic link there", Platform.isWindows());
        check(1111, "access_with_flags");
    }

    @Test
    public void closeMany() throws IOException {
        check(11111, "close_many");
    }

    @Test
    public void descriptorFlags() throws IOException {
        check(111111, "descriptor_flags");
    }

    @Test
    public void callFcntl() throws IOException {
        check(111, "call_fcntl");
    }

    @Test
    public void wrongFiles() throws IOException {
        check(11111, "wrong_files");
    }

    /** It leaves nothing behind in the directory for temporary files. */
    @Test
    public void memoryFile() throws IOException {
        String[] before = getTemporaryFiles();
        check(1111111, "memory_file");
        assertArrayEquals(before, getTemporaryFiles());
    }

    @Test
    public void seals() throws IOException {
        check(11111, "seals");
    }

    @Test
    public void sealedMappings() throws IOException {
        check(111111, "sealed_mappings");
    }

    @Test
    public void descriptors() throws IOException {
        check(11, "descriptors");
    }

    @Test
    public void longNames() throws IOException {
        check(11, "long_names");
    }

    @Test
    public void badPointerAfterWait() throws IOException {
        check(11, "bad_pointer_after_wait");
    }

    private static String[] getTemporaryFiles() {
        String[] names = new File(System.getProperty("java.io.tmpdir")).list((directory, name) -> name.endsWith(".memfd"));
        Arrays.sort(Objects.requireNonNull(names));
        return names;
    }

    @Test
    public void makeNode() throws IOException {
        check(11, "make_node");
    }

    @Test
    public void attributes() throws IOException {
        assumeFalse("It takes a privilege to make a symbolic link there", Platform.isWindows());
        check(11111111, "attributes");
    }

    @Test
    public void threadSignals() throws IOException {
        check(11111, "thread_signals");
    }

    @Test
    public void diskPriority() throws IOException {
        check(111, "disk_priority");
    }

    @Test
    public void scheduleAttributes() throws IOException {
        check(111, "schedule_attributes");
    }

    @Test
    public void preciseWait() throws IOException {
        check(11, "precise_wait");
    }

    @Test
    public void capabilities() throws IOException {
        check(111111, "capabilities");
    }

}
