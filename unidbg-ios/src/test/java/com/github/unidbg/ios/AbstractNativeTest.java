package com.github.unidbg.ios;

import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.HypervisorFactory;
import com.github.unidbg.arm.backend.KvmFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.ios.DarwinFileIO;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import static org.junit.Assert.assertEquals;

/**
 * Tests that are written in C, in src/test/native: functions of a library that return 0 or the line of what was wrong.
 */
abstract class AbstractNativeTest {

    static final File BINARIES = new File("src/test/resources/example_binaries");

    static {
        Locale.setDefault(Locale.US); // the guest has the language and the region of the host, and the texts of errors go by them
    }

    String libraryName;
    boolean threads = true;
    String loadedBefore; // another library
    String systemVersion = "7.1.2";
    DarwinResolver libraryResolver = new DarwinResolver();
    Object[] arguments = {}; // of each function
    IOResolver<DarwinFileIO> files; // that only the harness has
    Class<? extends BackendFactory> skipped; // the backend that cannot do what the functions take

    AbstractNativeTest(String libraryName) {
        this.libraryName = libraryName;
    }

    /**
     * As TestBackends of unidbg-android: -Dtest.hypervisor=true and -Dtest.kvm=true also test on what the machine has to
     * have for it.
     */
    static BackendFactory[] backendFactories() {
        List<BackendFactory> factories = new ArrayList<>(Arrays.asList(new Unicorn2Factory(false), new DynarmicFactory(false)));
        if (Boolean.getBoolean("test.hypervisor")) {
            factories.add(new HypervisorFactory(false));
        }
        if (Boolean.getBoolean("test.kvm")) {
            factories.add(new KvmFactory(false));
        }
        return factories.toArray(new BackendFactory[0]);
    }

    /**
     * What the test wants of the emulator.
     */
    void configure(DarwinApp.Builder builder, BackendFactory factory) {
    }

    /**
     * Before anything is loaded.
     */
    void prepare(DarwinApp app) {
    }

    final DarwinApp open(String fileName, BackendFactory factory) {
        DarwinApp.Builder builder = DarwinApp.builder(new File(BINARIES, fileName)).addBackendFactory(factory);
        configure(builder, factory);
        DarwinApp app = builder.open();
        app.getEmulator().getMemory().setLibraryResolver(libraryResolver);
        app.getEmulator().getSyscallHandler().setEnableThreadDispatcher(threads);
        app.setSystemVersion(systemVersion);
        if (files != null) {
            app.addIOResolver(files);
        }
        prepare(app);
        return app;
    }

    final void check(String... symbolNames) throws IOException {
        for (BackendFactory factory : backendFactories()) {
            if (factory.getClass() == skipped) {
                continue;
            }
            try (DarwinApp app = open(libraryName, factory)) {
                if (loadedBefore != null) {
                    app.getEmulator().getMemory().load(new File(BINARIES, loadedBefore));
                }
                app.load();
                for (String symbolName : symbolNames) {
                    assertEquals(symbolName + " on " + app.getEmulator().getBackend().getClass().getSimpleName(), 0, app.call(symbolName, arguments).intValue());
                }
            }
        }
    }

}
