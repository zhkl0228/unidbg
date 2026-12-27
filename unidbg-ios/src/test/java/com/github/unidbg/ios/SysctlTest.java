package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * What the kernel tells about itself and the machine. The functions are in src/test/native/sysctls.c.
 */
public class SysctlTest extends AbstractNativeTest {

    public SysctlTest() {
        super("libsysctls.dylib");
    }

    @Test
    public void values() throws IOException {
        check("sysctl_numbers", "sysctl_texts", "sysctl_by_number", "sysctl_process");
    }

    @Test
    public void results() throws IOException {
        check("sysctl_errors", "sysctl_sizes");
    }

    @Test
    public void host() throws IOException {
        check("host_basic");
    }

    @Test
    public void commPage() throws IOException {
        check("comm_page_reads");
    }

}
