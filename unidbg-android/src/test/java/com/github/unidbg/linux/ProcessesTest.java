package com.github.unidbg.linux;

import org.junit.Test;

import java.io.IOException;

/**
 * Children that go on running beside their parent. The functions are in src/test/native/android/processes.c, the numbers are what
 * they return on Linux.
 */
public class ProcessesTest extends NativeLibraryTest {

    public ProcessesTest() {
        super("processes");
    }

    @Test
    public void ownMemory() throws IOException {
        check(111, "own_memory");
    }

    @Test
    public void talk() throws IOException {
        check(111, "talk");
    }

    @Test
    public void ends() throws IOException {
        check(111111, "ends");
    }

    @Test
    public void signals() throws IOException {
        check(11111, "signals");
    }

    @Test
    public void ignoredChildren() throws IOException {
        check(111, "ignored_children");
    }

    @Test
    public void sharedMemory() throws IOException {
        check(111, "shared_memory");
    }

    @Test
    public void sharedLocks() throws IOException {
        check(11, "shared_locks");
    }

    @Test
    public void grandchildren() throws IOException {
        check(1111, "grandchildren");
    }

    @Test
    public void sharedFiles() throws IOException {
        check(11111, "shared_files");
    }

    @Test
    public void threads() throws IOException {
        check(11, "threads");
    }

    @Test
    public void mappings() throws IOException {
        check(111, "mappings");
    }

    @Test
    public void ownCode() throws IOException {
        check(11, "own_code");
    }

    @Test
    public void groups() throws IOException {
        check(111111, "groups");
    }

    @Test
    public void processFiles() throws IOException {
        check(111111, "process_files");
    }

    @Test
    public void atFork() throws IOException {
        check(11, "at_fork");
    }

    @Test
    public void leaveWithExit() throws IOException {
        check(111, "leave_with_exit");
    }

    @Test
    public void exitAfterVfork() throws IOException {
        check(11, "exit_after_vfork");
    }

    @Test
    public void cloneFunction() throws IOException {
        check(111, "clone_function");
    }

    @Test
    public void recordLocks() throws IOException {
        check(1111, "record_locks");
    }

}
