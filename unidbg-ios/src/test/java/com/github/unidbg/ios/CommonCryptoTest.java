package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * What CommonCrypto of iOS 7.1.2 does wrong, which src/main/native/ios/repairs corrects. The functions are in
 * src/test/native/common_crypto.m.
 */
public class CommonCryptoTest extends AbstractNativeTest {

    public CommonCryptoTest() {
        super("libcommon_crypto.dylib");
    }

    @Test
    public void symmetric() throws IOException {
        check("crypto_lengths", "crypto_part_of_block", "crypto_wrong_padding", "crypto_key_sizes", "crypto_authentication", "crypto_key_wrap");
    }

    @Test
    public void asymmetric() throws IOException {
        check("crypto_curves", "crypto_oaep");
    }

}
