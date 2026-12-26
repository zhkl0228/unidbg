package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * Programs in C++ for a newer system. The functions are in src/test/native/cpp_library.cpp.
 */
public class CppLibraryTest extends AbstractNativeTest {

    public CppLibraryTest() {
        super("libcpp_library.dylib");
    }

    @Test
    public void library() throws IOException {
        check("streams", "strings", "exceptions", "allocations", "times", "files", "formats");
    }

    @Test
    public void threads() throws IOException {
        check("shared_mutexes", "timed_mutexes", "threads", "atomic_waits");
    }

}
