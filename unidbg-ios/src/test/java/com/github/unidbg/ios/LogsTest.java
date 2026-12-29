package com.github.unidbg.ios;

import com.github.unidbg.arm.backend.BackendFactory;
import org.junit.Test;

import java.io.IOException;

/**
 * What a program logs with os_log, which goes to the standard error. The functions are in src/test/native/logs.m.
 */
public class LogsTest extends AbstractNativeTest {

    private String mode; // for the variable that says which types there are

    public LogsTest() {
        super("liblogs.dylib");
    }

    @Override
    void configure(DarwinApp.Builder builder, BackendFactory factory) {
        if (mode != null) {
            builder.addEnv("OS_ACTIVITY_MODE=" + mode);
        }
    }

    @Test
    public void messages() throws IOException {
        check("log_numbers", "log_texts", "log_decoders", "log_objects");
    }

    @Test
    public void types() throws IOException {
        check("log_types");
    }

    @Test
    public void debug() throws IOException {
        mode = "debug";
        check("log_debug");
    }

    @Test
    public void disabled() throws IOException {
        mode = "disable";
        check("log_disabled");
    }

}
