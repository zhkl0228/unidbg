package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.HypervisorFactory;
import com.github.unidbg.arm.backend.KvmFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.memory.Memory;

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

    static {
        Locale.setDefault(Locale.US); // the guest has the language and the region of the host, and the texts of errors go by them
    }

    private final String libraryName;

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

    Emulator<DarwinFileIO> createEmulator(BackendFactory factory) {
        return DarwinEmulatorBuilder.for64Bit().addBackendFactory(factory).build();
    }

    final void check(String... symbolNames) throws IOException {
        for (BackendFactory factory : backendFactories()) {
            if (factory.getClass() == skipped) {
                continue;
            }
            try (Emulator<DarwinFileIO> emulator = createEmulator(factory)) {
                Memory memory = emulator.getMemory();
                memory.setLibraryResolver(libraryResolver);
                ((MachOLoader) memory).setSystemVersion(systemVersion);
                emulator.getSyscallHandler().setEnableThreadDispatcher(threads);
                if (files != null) {
                    emulator.getSyscallHandler().addIOResolver(files);
                }
                if (loadedBefore != null) {
                    memory.load(new File("src/test/resources/example_binaries", loadedBefore));
                }
                Module module = memory.load(new File("src/test/resources/example_binaries", libraryName));
                for (String symbolName : symbolNames) {
                    assertEquals(symbolName + " on " + emulator.getBackend().getClass().getSimpleName(), 0, module.callFunction(emulator, "_" + symbolName, arguments).intValue());
                }
            }
        }
    }

}
