package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * Like {@link CppLibraryTest}, but built for iOS 12, for which the headers take other functions from the library.
 */
public class CppLibraryOlderTest extends AbstractNativeTest {

    public CppLibraryOlderTest() {
        super("libcpp_library_older.dylib");
    }

    @Test
    public void library() throws IOException {
        check("streams", "strings", "exceptions", "allocations", "times");
    }

    @Test
    public void threads() throws IOException {
        check("shared_mutexes", "timed_mutexes", "threads");
    }

}
