package com.github.unidbg.linux;

import org.junit.Test;

import java.io.IOException;

/**
 * The locks of flock and of fcntl. The functions are in src/test/native/android/file_locks.c.
 */
public class FileLocksTest extends NativeLibraryTest {

    public FileLocksTest() {
        super("file_locks");
    }

    @Test
    public void flock() throws IOException {
        check(0, "locks_of_files");
    }

    @Test
    public void fcntl() throws IOException {
        check(0, "locks_of_ranges");
        check(0, "locks_of_process");
    }

    @Test
    public void waits() throws IOException {
        check(0, "locks_waited_for");
    }

    @Test
    public void child() throws IOException {
        check(0, "locks_of_parent");
    }

}
