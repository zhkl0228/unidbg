package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.IOResolver;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.memory.Memory;

import java.io.File;
import java.io.IOException;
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

    AbstractNativeTest(String libraryName) {
        this.libraryName = libraryName;
    }

    static BackendFactory[] backendFactories() {
        return new BackendFactory[]{new Unicorn2Factory(false), new DynarmicFactory(false)};
    }

    Emulator<DarwinFileIO> createEmulator(BackendFactory factory) {
        return DarwinEmulatorBuilder.for64Bit().addBackendFactory(factory).build();
    }

    final void check(String... symbolNames) throws IOException {
        for (BackendFactory factory : backendFactories()) {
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
