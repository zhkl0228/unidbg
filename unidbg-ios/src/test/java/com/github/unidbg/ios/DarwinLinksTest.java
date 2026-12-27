package com.github.unidbg.ios;

import com.sun.jna.Platform;
import org.junit.Test;

import java.io.IOException;

import static org.junit.Assume.assumeFalse;

/**
 * The working directory, symbolic links, hard links, and the calls that take the descriptor of a directory. The functions are
 * in src/test/native/links.c.
 */
public class DarwinLinksTest extends AbstractNativeTest {

    public DarwinLinksTest() {
        super("liblinks.dylib");
    }

    @Test
    public void workingDirectory() throws IOException {
        check("working_directory");
    }

    @Test
    public void symbolicLinks() throws IOException {
        checkWithSymbolicLinks("symbolic_links", "open_links", "rename_links", "link_status");
    }

    @Test
    public void hardLinks() throws IOException {
        checkWithSymbolicLinks("hard_links");
    }

    @Test
    public void directoryCalls() throws IOException {
        checkWithSymbolicLinks("directory_calls");
    }

    @Test
    public void attributes() throws IOException {
        checkWithSymbolicLinks("get_attributes", "set_attributes");
    }

    /** Those that a program makes without the function of the C library. */
    @Test
    public void directCalls() throws IOException {
        checkWithSymbolicLinks("indirect_calls", "direct_calls");
    }

    private void checkWithSymbolicLinks(String... functions) throws IOException {
        assumeFalse("It takes a privilege to make a link there", Platform.isWindows());
        check(functions);
    }

}
