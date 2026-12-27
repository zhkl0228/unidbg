package com.github.unidbg.linux;

import com.sun.jna.Platform;
import org.junit.Test;

import java.io.IOException;

import static org.junit.Assume.assumeFalse;

/**
 * What inotify tells about files. The functions are in src/test/native/android/file_events.c, the numbers are what they return on
 * Linux.
 */
public class FileEventsTest extends NativeLibraryTest {

    public FileEventsTest() {
        super("file_events");
    }

    @Test
    public void oneFile() throws IOException {
        check(1111111, "one_file");
    }

    @Test
    public void directory() throws IOException {
        assumeFalse("It takes a privilege to make a symbolic link there", Platform.isWindows());
        check(11111111, "directory");
    }

    @Test
    public void both() throws IOException {
        check(11111, "both");
    }

    @Test
    public void deletedLater() throws IOException {
        check(1111, "deleted_later");
    }

    @Test
    public void renamed() throws IOException {
        check(11111, "renamed");
    }

    @Test
    public void otherCalls() throws IOException {
        check(11111, "other_calls");
    }

    @Test
    public void options() throws IOException {
        assumeFalse("It takes a privilege to make a symbolic link there", Platform.isWindows());
        check(111111, "options");
    }

    @Test
    public void reading() throws IOException {
        check(1111, "reading");
    }

    @Test
    public void waiting() throws IOException {
        check(1, "waiting");
    }

    @Test
    public void ownProcess() throws IOException {
        check(11, "own_process");
    }

}
