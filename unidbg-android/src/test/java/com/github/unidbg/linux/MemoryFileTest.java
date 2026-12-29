package com.github.unidbg.linux;

import org.junit.Test;

import java.io.IOException;

/**
 * Files that are only in memory, which a program has mapped at several addresses. The functions are in
 * src/test/native/android/file_memory.c.
 */
public class MemoryFileTest extends NativeLibraryTest {

    public MemoryFileTest() {
        super("file_memory");
    }

    @Test
    public void oneMemory() throws IOException {
        check(111111, "one_memory");
    }

    @Test
    public void code() throws IOException {
        check(1111, "code");
    }

    @Test
    public void parts() throws IOException {
        check(11111111, "parts");
    }

    @Test
    public void moved() throws IOException {
        check(111, "moved");
    }

    @Test
    public void length() throws IOException {
        check(11111, "length");
    }

    @Test
    public void processes() throws IOException {
        check(11111, "processes");
    }

    @Test
    public void ashmem() throws IOException {
        check(1111, "ashmem");
    }

}
