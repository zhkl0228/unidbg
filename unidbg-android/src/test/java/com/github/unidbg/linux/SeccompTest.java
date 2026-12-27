package com.github.unidbg.linux;

import org.junit.Test;

import java.io.IOException;

/**
 * Filters of system calls that the guest sets up with seccomp, to refuse a call or to handle it with SIGSYS.
 */
public class SeccompTest extends NativeLibraryTest {

    public SeccompTest() {
        super("seccomp");
    }

    @Test
    public void errors() throws IOException {
        check(111111, "errors");
    }

    @Test
    public void errnoOfFilter() throws IOException {
        check(1111, "errno_of_filter");
    }

    @Test
    public void arithmetic() throws IOException {
        check(19, "arithmetic");
    }

    @Test
    public void trap() throws IOException {
        check(11111, "trap");
    }

    @Test
    public void strict() throws IOException {
        check(1, "strict");
    }

    @Test
    public void actions() throws IOException {
        check(71, "actions");
    }

    @Test
    public void threads() throws IOException {
        check(11111, "threads");
    }

}
