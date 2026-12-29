package com.github.unidbg.linux;

import org.junit.Test;

import java.io.IOException;

/**
 * What the files of the process in /proc tell. The functions are in src/test/native/android/process_files.c.
 */
public class ProcessFilesTest extends NativeLibraryTest {

    public ProcessFilesTest() {
        super("process_files");
    }

    @Test
    public void processStatus() throws IOException {
        check(111111, "process_status");
    }

    @Test
    public void signalStatus() throws IOException {
        check(11111, "signal_status");
    }

    @Test
    public void memoryStatus() throws IOException {
        check(111111, "memory_status");
    }

    @Test
    public void threadStatus() throws IOException {
        check(11111111, "thread_status");
    }

    @Test
    public void threadDirectory() throws IOException {
        check(1111, "thread_directory");
    }

    @Test
    public void limitsAndVariables() throws IOException {
        check(11111, "limits_and_variables");
    }

}
