package com.github.unidbg.ios;

import com.dd.plist.NSDictionary;
import com.dd.plist.PropertyListParser;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.firmware.Firmware;
import com.github.unidbg.ios.mach.Telephony;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.unix.UnixSyscallHandler;
import org.junit.Before;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.UUID;

import static org.junit.Assume.assumeNotNull;

/**
 * The libraries of a {@link Firmware}. They are too large for every run, so -Dtest.firmware names the IPSW or the directory with its
 * files. The functions are in src/test/native/firmware.m, and in what other tests have for later systems than iOS 7.1.
 */
public class FirmwareTest extends AbstractNativeTest {

    private static final String FIRMWARE = System.getProperty("test.firmware");

    private boolean entitled;
    private String processName = "unidbg";

    public FirmwareTest() {
        super("libfirmware.dylib");
    }

    private File directory;
    private String build;

    @Before
    public void findFirmware() throws Exception {
        assumeNotNull(FIRMWARE);
        directory = Firmware.getFiles(new File(FIRMWARE));
        NSDictionary system = (NSDictionary) PropertyListParser.parse(new File(directory, DarwinResolver.SYSTEM_VERSION));
        systemVersion = system.get("ProductVersion").toString();
        build = system.get("ProductBuildVersion").toString();
    }

    private int getMajorVersion() {
        return new SystemVersion(systemVersion).major;
    }

    @Override
    Emulator<DarwinFileIO> createEmulator(BackendFactory factory) {
        return new DarwinARM64Emulator(processName, null, Collections.singletonList(factory), DarwinARM64Emulator.FIRMWARE_ENV + directory) {
            @Override
            protected UnixSyscallHandler<DarwinFileIO> createSyscallHandler(SvcMemory svcMemory) {
                ARM64SyscallHandler handler = new ARM64SyscallHandler(svcMemory) {
                    @Override
                    protected byte[] getEntitlements(Emulator<?> emulator) {
                        return entitled ? "<plist version=\"1.0\"><dict><key>com.apple.developer.networking.wifi-info</key><true/></dict></plist>".getBytes(StandardCharsets.UTF_8) : null;
                    }
                };
                handler.getIdentifiers().setIdentifierForVendor(UUID.fromString("01234567-89ab-cdef-0123-456789abcdef"));
                handler.getIdentifiers().setAdvertisingIdentifier(UUID.fromString("fedcba98-7654-3210-fedc-ba9876543210"));
                Telephony telephony = handler.getTelephony();
                telephony.setCarrierName("unidbg");
                telephony.setMobileCountryCode("001");
                telephony.setMobileNetworkCode("01");
                telephony.setIsoCountryCode("xx");
                return handler;
            }
        };
    }

    @Test
    public void device() throws IOException {
        check("device", "identifiers");
        arguments = new Object[]{systemVersion, build};
        check("system_version");
    }

    @Test
    public void phone() throws IOException {
        check("telephony", "cellular_data");
    }

    @Test
    public void rights() throws IOException {
        check("location", "touch");
    }

    @Test
    public void network() throws IOException {
        arguments = new Object[]{getMajorVersion() >= 12 ? 0 : 1}; // before that it takes no entitlement
        check("wifi");
        entitled = true;
        arguments = new Object[]{1};
        check("wifi");
        arguments = new Object[]{getMajorVersion()};
        check("name_servers");
    }

    @Test
    public void fileTypes() throws IOException {
        libraryName = "libolder_file_types.dylib";
        processName = FileTypesTest.PROCESS_NAME;
        files = FileTypesTest::resolve;
        check("type_functions", "dynamic_types", "types_of_files", "types_by_mode", "own_types");
    }

    @Test
    public void registry() throws IOException {
        libraryName = "libiokit.dylib";
        check("iokit_paths", "iokit_iterators", "iokit_properties", "iokit_phone", "iokit_services", "iokit_power");
        check("iokit_objects", "iokit_matching", "iokit_threads"); // the first counts references
    }

    @Test
    public void gestalt() throws IOException {
        libraryName = "libmobile_gestalt.dylib";
        check("gestalt_screen", "gestalt_refused", "container_path");
    }

    @Test
    public void kernelStatistics() throws IOException {
        libraryName = "libtask_info.dylib";
        check("info_of_host", "info_of_system_memory", "info_of_memory", "info_of_task", "info_of_times", "info_of_threads", "info_of_queues", "suspended_threads");
    }

    @Test
    public void files() throws IOException {
        libraryName = "libfile_locks.dylib";
        check("locks_of_files", "locks_of_both_kinds", "locks_waited_for");
        if (getMajorVersion() >= 9) { // which brought the locks of an open file
            check("locks_of_ranges", "locks_of_process", "locks_of_ranges_waited_for");
        }
    }

    @Test
    public void sockets() throws IOException {
        libraryName = "libsocket_io.dylib";
        check("tcp_connect", "tcp_shutdown", "tcp_statistics", "udp", "stream_pair");
    }

    @Test
    public void signals() throws IOException {
        libraryName = "libsignals.dylib";
        check("blocked_signals", "handler_masks", "threads_of_signals", "handled_abort");
    }

}
