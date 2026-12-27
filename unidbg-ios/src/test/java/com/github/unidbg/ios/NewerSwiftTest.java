package com.github.unidbg.ios;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;

import java.io.IOException;

/**
 * The libraries of Swift that src/main/native/ios/swift builds, of which the older part of a target uses those that the frameworks have
 * by now as well, and CryptoKit and Combine. The functions are in src/test/native/newer_swift.swift and newer_frameworks.swift.
 */
@RunWith(Parameterized.class)
public class NewerSwiftTest extends AbstractNativeTest {

    @Parameterized.Parameters(name = "iOS {0}")
    public static Object[] versions() {
        return new Object[]{15, 26};
    }

    public NewerSwiftTest(int version) {
        super("libnewer_swift_" + version + ".dylib");
        systemVersion = "26.0";
    }

    @Test
    public void language() throws IOException {
        check("newer_language", "newer_regex", "newer_observation", "newer_synchronization");
    }

    @Test
    public void queuesAndTasks() throws IOException {
        check("newer_queues", "newer_tasks");
    }

    @Test
    public void logs() throws IOException {
        check("newer_logs");
    }

    @Test
    public void values() throws IOException {
        check("newer_graphics", "newer_values");
    }

    @Test
    public void urls() throws IOException {
        check("newer_urls", "newer_invalid_urls", "newer_file_urls");
    }

    @Test
    public void locales() throws IOException {
        check("newer_locales");
    }

    @Test
    public void types() throws IOException {
        check("newer_types");
    }

    @Test
    public void formatters() throws IOException {
        check("newer_formatters");
    }

    @Test
    public void crypto() throws IOException {
        check("newer_digests", "newer_ciphers", "newer_curves", "newer_invalid_keys", "newer_encapsulation", "newer_enclave");
    }

    @Test
    public void publishers() throws IOException {
        check("newer_publishers", "newer_foundation_publishers", "newer_publisher_values");
    }

}
