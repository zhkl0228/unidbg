package com.github.unidbg.linux;

import org.junit.Test;

import java.io.IOException;

/**
 * Memory mappings and file descriptors. The functions are in src/test/native/android/files.c, the numbers are what they
 * return on Linux.
 */
public class FilesTest extends NativeLibraryTest {

    public FilesTest() {
        super("files");
    }

    @Test
    public void mapFileFixed() throws IOException {
        check(11111, "map_file_fixed");
    }

    @Test
    public void mapFileUnaligned() throws IOException {
        check(1022, "map_file_unaligned");
    }

    @Test
    public void mapFileHint() throws IOException {
        check(11, "map_file_hint");
    }

    @Test
    public void unmapParts() throws IOException {
        check(11111, "unmap_parts");
    }

    @Test
    public void unmapProtected() throws IOException {
        check(111, "unmap_protected");
    }

    @Test
    public void dupFile() throws IOException {
        check(11111, "dup_file");
    }

    @Test
    public void dupPipe() throws IOException {
        check(111, "dup_pipe");
    }

    @Test
    public void truncateFile() throws IOException {
        check(1111, "truncate_file");
    }

    @Test
    public void getLock() throws IOException {
        check(11, "get_lock");
    }

    @Test
    public void netlinkRaw() throws IOException {
        check(1, "netlink_raw");
    }

    @Test
    public void cpuTime() throws IOException {
        check(11, "cpu_time");
    }
}
