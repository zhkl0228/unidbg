package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.unix.UnixSyscallHandler;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collections;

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
            try (Emulator<DarwinFileIO> emulator = super.createEmulator(factory)) {
                emulator.getMemory().setLibraryResolver(libraryResolver);
                emulator.getSyscallHandler().setEnableThreadDispatcher(true);
                Module program = emulator.getMemory().load(new File("src/test/resources/example_binaries/entitled"));
                assertEquals(0, program.callEntry(emulator));
            }
        }
    }

    @Override
    Emulator<DarwinFileIO> createEmulator(BackendFactory factory) {
        if (allowedKeys == null && sandboxed) {
            return super.createEmulator(factory);
        }
        return new DarwinARM64Emulator(null, null, Collections.singletonList(factory)) {
            @Override
            protected UnixSyscallHandler<DarwinFileIO> createSyscallHandler(SvcMemory svcMemory) {
                return new ARM64SyscallHandler(svcMemory) {
                    @Override
                    protected byte[] getEntitlements(Emulator<?> emulator) {
                        return allowedKeys == null ? null : ("<plist version=\"1.0\"><dict><key>com.apple.private.MobileGestalt.AllowedProtectedKeys</key>" +
                                "<array>" + allowedKeys + "</array></dict></plist>").getBytes(StandardCharsets.UTF_8);
                    }

                    @Override
                    protected boolean isSandboxed() {
                        return sandboxed;
                    }
                };
            }
        };
    }

}
