package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * The registry of IOKit, which the stand-in reads from the property lists next to it. The functions are in src/test/native/iokit.c.
 */
public class IOKitTest extends AbstractNativeTest {

    public IOKitTest() {
        super("libiokit.dylib");
    }

    @Test
    public void registry() throws IOException {
        check("iokit_paths", "iokit_iterators", "iokit_properties", "iokit_phone");
    }

    @Test
    public void matching() throws IOException {
        check("iokit_objects", "iokit_matching", "iokit_threads"); // the first counts references
    }

    @Test
    public void services() throws IOException {
        check("iokit_services", "iokit_power");
    }

}
