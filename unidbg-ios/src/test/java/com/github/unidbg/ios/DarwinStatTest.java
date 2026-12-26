package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * What stat gives of files, and the calls that change it. The functions are in src/test/native/file_stat.c.
 */
public class DarwinStatTest extends AbstractNativeTest {

    public DarwinStatTest() {
        super("libfile_stat.dylib");
    }

    @Test
    public void attributes() throws IOException {
        check("stat_modes", "stat_access", "stat_owner", "stat_flags", "stat_times", "stat_attributes", "stat_xattr");
    }

    @Test
    public void files() throws IOException {
        check("stat_sizes", "stat_numbers", "stat_deleted", "stat_errors", "stat_devices", "stat_volumes");
    }

}
