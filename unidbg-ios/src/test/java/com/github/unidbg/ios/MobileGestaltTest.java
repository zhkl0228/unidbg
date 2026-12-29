package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.BackendFactory;
import org.junit.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertEquals;

/**
 * What MobileGestalt tells of the device: to an app, to a program with entitlements and to one outside of a sandbox. The functions
 * are in src/test/native/mobile_gestalt.m.
 */
public class MobileGestaltTest extends AbstractNativeTest {

    private static final String ALL_KEYS = "<string>WifiAddress</string><string>WifiAddressData</string><string>BluetoothAddress</string>" +
            "<string>BluetoothAddressData</string><string>IntegratedCircuitCardIdentifier</string><string>MobileEquipmentIdentifier</string>" +
            "<string>InternationalMobileEquipmentIdentity</string><string>UniqueChipID</string><string>SerialNumber</string>" +
            "<string>UniqueDeviceID</string><string>UniqueDeviceIDData</string>"; // as mobileactivationd has them

    private String allowedKeys;
    private boolean sandboxed = true;

    public MobileGestaltTest() {
        super("libmobile_gestalt.dylib");
    }

    @Test
    public void app() throws IOException {
        check("gestalt_open", "gestalt_screen", "gestalt_phone", "gestalt_refused", "entitlements_none", "container_path");
    }

    @Test
    public void allowedKeys() throws IOException {
        allowedKeys = ALL_KEYS;
        check("entitlements_some", "gestalt_allowed");
        allowedKeys = "<string>UniqueDeviceID</string>";
        check("entitlements_some", "gestalt_one");
    }

    @Test
    public void outsideOfSandbox() throws IOException {
        sandboxed = false;
        check("sandboxed", "gestalt_allowed", "gestalt_open", "container_path");
    }

    /**
     * The program brings its entitlements in its signature.
     */
    @Test
    public void signedProgram() throws IOException {
        for (BackendFactory factory : backendFactories()) {
            try (DarwinApp app = open("entitled", factory)) {
                assertEquals(0, app.run());
            }
        }
    }

    @Override
    void configure(DarwinApp.Builder builder, BackendFactory factory) {
        if (allowedKeys == null && sandboxed) {
            return;
        }
        builder.setSyscallHandler(svcMemory -> new ARM64SyscallHandler(svcMemory) {
            @Override
            protected byte[] getEntitlements(Emulator<?> emulator) {
                return allowedKeys == null ? null : ("<plist version=\"1.0\"><dict><key>com.apple.private.MobileGestalt.AllowedProtectedKeys</key>" +
                        "<array>" + allowedKeys + "</array></dict></plist>").getBytes(StandardCharsets.UTF_8);
            }

            @Override
            protected boolean isSandboxed() {
                return sandboxed;
            }
        });
    }

}
