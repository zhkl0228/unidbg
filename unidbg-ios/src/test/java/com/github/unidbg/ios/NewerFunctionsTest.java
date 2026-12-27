package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * More functions of the system since iOS 8, up to those of iOS 18, which the libraries of iOS 7.1 do not have. The functions
 * are in src/test/native/newer_functions.c.
 */
public class NewerFunctionsTest extends AbstractNativeTest {

    public NewerFunctionsTest() {
        super("libnewer_functions.dylib");
    }

    @Test
    public void files() throws IOException {
        check("file_offsets", "file_renames", "file_names");
    }

    @Test
    public void texts() throws IOException {
        check("texts", "memory_streams");
    }

    @Test
    public void threads() throws IOException {
        check("thread_attributes", "mutex_first_fit", "waits_on_address", "activities");
    }

    @Test
    public void images() throws IOException {
        check("images");
    }

    @Test
    public void messages() throws IOException {
        check("xpc_objects");
    }

    @Test
    public void crypto() throws IOException {
        check("crypto_gcm", "crypto_others");
    }

    @Test
    public void zlib() throws IOException {
        check("zlib");
    }

    @Test
    public void coreFoundation() throws IOException {
        check("core_foundation");
    }

}
