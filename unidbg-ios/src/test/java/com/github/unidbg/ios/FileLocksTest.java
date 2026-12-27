package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * The locks of flock, of fcntl and of open. The functions are in src/test/native/file_locks.c.
 */
public class FileLocksTest extends AbstractNativeTest {

    public FileLocksTest() {
        super("libfile_locks.dylib");
    }

    @Test
    public void withoutWaiting() throws IOException {
        check("locks_of_files", "locks_of_both_kinds");
    }

    @Test
    public void waits() throws IOException {
        check("locks_waited_for");
    }

}
