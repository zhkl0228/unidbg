package com.github.unidbg.ios;

import com.dd.plist.NSDictionary;
import com.dd.plist.PropertyListParser;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.debugger.Breaker;
import com.github.unidbg.ios.firmware.Firmware;
import com.github.unidbg.ios.mach.Telephony;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeNotNull;
import static org.junit.Assume.assumeTrue;

/**
 * The libraries of a {@link Firmware}. They are too large for every run, so -Dtest.firmware names the IPSW or the directory with its
 * files. The functions are in src/test/native/firmware.m, and in what other tests have for later systems than iOS 7.1.
 */
public class FirmwareTest extends AbstractNativeTest {

    private static final String FIRMWARE = System.getProperty("test.firmware");

    private boolean entitled;
    private boolean sandboxed = true;
    private String processName = "unidbg";

    public FirmwareTest() {
        super("libfirmware.dylib");
    }

    private File directory;
    private String build;

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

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
    void configure(DarwinApp.Builder builder, BackendFactory factory) {
        builder.setFirmware(directory).setProcessName(processName).setSyscallHandler(this::createSyscallHandler);
    }

    private ARM64SyscallHandler createSyscallHandler(SvcMemory svcMemory) {
        ARM64SyscallHandler handler = new ARM64SyscallHandler(svcMemory) {
            @Override
            protected boolean isSandboxed() {
                return sandboxed;
            }

            @Override
            protected byte[] getEntitlements(Emulator<?> emulator) {
                return entitled ? "<plist version=\"1.0\"><dict><key>com.apple.developer.networking.wifi-info</key><true/><key>com.apple.captive.private</key><true/></dict></plist>".getBytes(StandardCharsets.UTF_8) : null;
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
        check("location", "touch", "kernel_calls");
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
    public void crashReasons() throws IOException {
        assumeTrue(getMajorVersion() >= 9); // before that the libraries leave none
        for (BackendFactory factory : backendFactories()) {
            try (DarwinApp app = DarwinApp.builder(new File("src/test/resources/example_binaries/libfirmware.dylib")).setFirmware(new File(FIRMWARE)).addBackendFactory(factory).open()) {
                app.load();
                IllegalStateException failure = assertThrows(IllegalStateException.class, () -> app.call("uncaught_exception"));
                assertTrue(failure.getMessage(), failure.getMessage().contains("uncaught exception of type NSException"));
                if (getMajorVersion() >= 10) {
                    DarwinSyscallHandler handler = (DarwinSyscallHandler) app.getEmulator().getSyscallHandler();
                    handler.setBreaker(new FailingBreaker(app.getEmulator()));
                    assertThrows(IllegalStateException.class, () -> app.call("wait_for_own_queue"));
                    String reason = handler.getCrashReason(app.getEmulator());
                    assertTrue(reason, reason.contains("sync called on queue already owned by current thread"));
                }
            }
        }
    }

    private static void call(DarwinApp app, String function) {
        assertEquals(function + " on " + app.getEmulator().getBackend().getClass().getSimpleName(), 0, app.call(function).intValue());
    }

    /**
     * The functions are in src/test/native/launch.m
     */
    @Test
    public void launch() throws Exception {
        File ipa = folder.newFile("Launch.ipa");
        DarwinAppTest.writeIpa(ipa, "Launch");
        for (BackendFactory factory : backendFactories()) {
            try (DarwinApp app = DarwinApp.builder(ipa).setFirmware(new File(FIRMWARE)).addBackendFactory(factory).open()) {
                assertEquals(0, app.run());
                call(app, "launched");
                call(app, "main_queue");
                call(app, "views");
                int before = app.call("ticks").intValue();
                for (int i = 0; i < 20 && app.call("ticks").intValue() < before + 2; i++) { // the keyboard and the layout come first
                    app.getEmulator().getThreadDispatcher().runThreads(500, TimeUnit.MILLISECONDS);
                }
                int ticks = app.call("ticks").intValue();
                assertTrue(before + " and " + ticks, ticks >= before + 2);
                app.call("work");
                long start = System.nanoTime();
                app.getEmulator().getThreadDispatcher().runThreads(100, TimeUnit.MILLISECONDS);
                long took = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
                assertTrue("The main thread is not done after " + took + " ms", took < 5000); // it gets 10 seconds to become idle
                call(app, "after_work");
                call(app, "launched");
            }
        }
    }

    /**
     * In place of the debugger, which would wait for commands.
     */
    private static final class FailingBreaker implements Breaker {
        private final Emulator<?> emulator;

        FailingBreaker(Emulator<?> emulator) {
            this.emulator = emulator;
        }

        @Override
        public void debug(String reason) {
            throw new UnsupportedOperationException(reason);
        }

        @Override
        public void brk(UnidbgPointer pc, int svcNumber) {
            emulator.getBackend().emu_stop();
            throw new BackendException("Trap at " + pc);
        }
    }

    @Test
    public void fileTypes() throws IOException {
        libraryName = getMajorVersion() < 14 ? "libolder_file_types.dylib" : "libfile_types.dylib";
        processName = FileTypesTest.PROCESS_NAME;
        files = FileTypesTest::resolve;
        check("type_functions", "dynamic_types", "types_of_files", "types_by_mode", "own_types");
        if (getMajorVersion() >= 14) { // which brought UTType
            check("type_objects");
        }
    }

    /**
     * As in {@link DarwinProcessesTest}.
     */
    @Test
    public void processes() throws IOException {
        libraryName = "libprocesses.dylib";
        sandboxed = false;
        check("own_memory", "talks", "crashes", "ends_by_signal", "leaves_with_exit", "signals", "shared_memory", "shared_locks", "grandchildren", "shared_files");
        check("threads", "at_fork", "child_of_vfork", "own_ports", "events_of_child", "descriptions");
    }

    /**
     * The compiler makes {@link SwiftFunctionsTest} for iOS 15 and newer.
     */
    @Test
    public void swift() throws IOException {
        assumeTrue(getMajorVersion() >= 15);
        libraryName = "libswift_functions.dylib";
        check("swift_strings", "swift_types", "swift_errors", "swift_objc", "swift_json", "swift_values", "swift_queues", "swift_queue_types");
        check("swift_tasks", "swift_task_groups", "swift_task_sleep", "swift_continuations", "swift_main_actor");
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
        check("tcp_connect", "tcp_shutdown", "tcp_statistics", "tcp_connection_info", "udp", "stream_pair");
    }

    @Test
    public void signals() throws IOException {
        libraryName = "libsignals.dylib";
        check("blocked_signals", "handler_masks", "threads_of_signals", "handled_abort");
    }

    /** An app that is made for macOS 14, which calls a function that came with iOS 16. */
    @Test
    public void macApp() {
        assumeTrue(getMajorVersion() >= 16);
        File file = new File("src/test/resources/example_binaries/macos/Greeting.app");
        for (BackendFactory factory : backendFactories()) {
            try (DarwinApp app = DarwinApp.builder(file).setFirmware(directory).addBackendFactory(factory).setRootDir(folder.getRoot()).open()) {
                app.load();
                assertEquals("Hello, firmware!", app.callObjc("Greeter", "greet:", "firmware"));
            }
        }
    }

}
