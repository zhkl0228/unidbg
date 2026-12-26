package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * The times of CoreMedia. The functions are in src/test/native/core_media.c.
 */
public class CoreMediaTest extends AbstractNativeTest {

    public CoreMediaTest() {
        super("libcore_media.dylib");
    }

    @Test
    public void times() throws IOException {
        check("time_made", "time_converted", "time_compared", "time_described");
    }

    @Test
    public void arithmetic() throws IOException {
        check("time_added", "time_multiplied");
    }

    @Test
    public void ranges() throws IOException {
        check("time_ranges");
    }

}
