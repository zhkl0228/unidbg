package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * What the kernel tells of the memory of the process, and memory at a second address. The functions are in
 * src/test/native/memory_regions.c.
 */
public class MemoryRegionsTest extends AbstractNativeTest {

    public MemoryRegionsTest() {
        super("libmemory_regions.dylib");
    }

    @Test
    public void regions() throws IOException {
        check("regions_of_memory", "regions_of_files", "all_regions");
    }

    @Test
    public void remapped() throws IOException {
        check("remapped", "rewritten_code");
    }

}
