package com.github.unidbg.linux;

import com.sun.jna.Platform;
import org.junit.Test;

import java.io.IOException;

import static org.junit.Assume.assumeFalse;

/**
 * The working directory, symbolic links and hard links. The functions are in src/test/native/android/links.c, the numbers are
 * what they return on Linux.
 */
public class LinksTest extends NativeLibraryTest {

    public LinksTest() {
        super("links");
    }

    @Test
    public void workingDirectory() throws IOException {
        check(111111111, "working_directory");
    }

    @Test
    public void lostDirectory() throws IOException {
        check(11111, "lost_directory");
    }

    @Test
    public void makeSymbolicLinks() throws IOException {
        checkWithSymbolicLinks(11111111, "make_symbolic_links");
    }

    @Test
    public void followSymbolicLinks() throws IOException {
        checkWithSymbolicLinks(111111111, "follow_symbolic_links");
    }

    @Test
    public void openSymbolicLinks() throws IOException {
        checkWithSymbolicLinks(11111111, "open_symbolic_links");
    }

    @Test
    public void renameSymbolicLinks() throws IOException {
        checkWithSymbolicLinks(11111111, "rename_symbolic_links");
    }

    @Test
    public void symbolicLinkStatus() throws IOException {
        checkWithSymbolicLinks(111111, "symbolic_link_status");
    }

    @Test
    public void hardLinks() throws IOException {
        check(111111111, "hard_links");
    }

    @Test
    public void replaceHardLink() throws IOException {
        check(111, "replace_hard_link");
    }

    @Test
    public void linkAtDirectory() throws IOException {
        checkWithSymbolicLinks(111111111, "link_at_directory");
    }

    private void checkWithSymbolicLinks(int expected, String function) throws IOException {
        assumeFalse("It takes a privilege to make a link there", Platform.isWindows());
        check(expected, function);
    }

}
