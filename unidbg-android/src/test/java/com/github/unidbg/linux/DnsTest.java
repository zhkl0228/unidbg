package com.github.unidbg.linux;

import org.junit.Test;

/** The libc resolves names with the resolver of the host, as netd answers it. In src/test/native/android/dns.c. */
public class DnsTest extends NativeLibraryTest {

    public DnsTest() {
        super("dns");
    }

    @Test
    public void gethostbyname() throws Exception {
        check(0, "by_name");
    }

    @Test
    public void gethostbyaddr() throws Exception {
        check(0, "by_address");
        check64(0, "by_address6"); // which Android 4.4 has no name for
    }

    @Test
    public void getaddrinfo() throws Exception {
        check(0, "address_info");
    }

}
