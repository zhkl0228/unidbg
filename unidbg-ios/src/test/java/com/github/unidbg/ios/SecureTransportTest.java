package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.unix.UnixSyscallHandler;
import org.junit.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collections;

/**
 * What systems after iOS 7.1 added to SecureTransport, and the passwords that an app shares with Safari. The functions are in
 * src/test/native/secure_transport.m.
 */
public class SecureTransportTest extends AbstractNativeTest {

    private static final String ENTITLEMENTS = "<plist version=\"1.0\"><dict><key>com.apple.developer.associated-domains</key><array>"
            + "<string>applinks:other.unidbg.test</string><string>webcredentials:shared.unidbg.test?mode=developer</string></array></dict></plist>";

    private boolean entitled;

    public SecureTransportTest() {
        super("libsecure_transport.dylib");
    }

    @Override
    Emulator<DarwinFileIO> createEmulator(BackendFactory factory) {
        return new DarwinARM64Emulator(null, null, Collections.singletonList(factory)) {
            @Override
            protected UnixSyscallHandler<DarwinFileIO> createSyscallHandler(SvcMemory svcMemory) {
                return new ARM64SyscallHandler(svcMemory) {
                    @Override
                    protected byte[] getEntitlements(Emulator<?> emulator) {
                        return entitled ? ENTITLEMENTS.getBytes(StandardCharsets.UTF_8) : null;
                    }
                };
            }
        };
    }

    @Test
    public void protocols() throws IOException {
        check("tls_protocols", "tls_chosen_protocol");
    }

    @Test
    public void serverName() throws IOException {
        check("tls_server_name");
    }

    @Test
    public void configurations() throws IOException {
        check("tls_configurations");
    }

    @Test
    public void aesGcm() throws IOException {
        check("tls_aes_gcm");
    }

    @Test
    public void chosenSuite() throws IOException {
        check("tls_chosen_suite");
    }

    @Test
    public void errors() throws IOException {
        check("tls_errors");
    }

    @Test
    public void handshakeAgain() throws IOException {
        check("tls_handshake_again");
    }

    @Test
    public void sharedCredentials() throws IOException {
        arguments = new Object[]{0};
        check("shared_credentials");
        entitled = true;
        arguments = new Object[]{1};
        check("shared_credentials");
    }

}
