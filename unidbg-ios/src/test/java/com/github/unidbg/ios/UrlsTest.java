package com.github.unidbg.ios;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;

import java.io.IOException;

/**
 * How a text is read as a URL, by the version of the system and by the SDK that the program was built with. The functions are in
 * src/test/native/urls.m, and they are the same on the systems themselves.
 */
@RunWith(Parameterized.class)
public class UrlsTest extends AbstractNativeTest {

    @Parameterized.Parameters(name = "iOS {0}, SDK {1}")
    public static Object[][] versions() {
        return new Object[][]{{"7.1.2", 17}, {"12.4", 16}, {"16.6", 17}, {"17.4", 16}, {"17.4", 17}, {"26.5", 17}, {"27.0", 16}, {"27.0", 17}};
    }

    private final int sdk;

    public UrlsTest(String systemVersion, int sdk) {
        super("liburls_" + sdk + ".dylib");
        this.sdk = sdk;
        this.systemVersion = systemVersion;
    }

    @Test
    public void urls() throws IOException {
        check("url_encoding", "url_components", "url_parameters");
        if (sdk >= 17) { // which has the methods
            check("url_encoding_by_request");
        }
    }

}
