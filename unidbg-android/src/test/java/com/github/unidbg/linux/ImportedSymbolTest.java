package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.memory.Memory;
import org.junit.Test;

import java.io.File;
import java.util.HashSet;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

public class ImportedSymbolTest {

    private static final File LIBRARY = new File("src/test/resources/example_binaries/armeabi-v7a/libnative-lib.so");

    @Test
    public void relocatedImportsAreRecorded() throws Exception {
        try (AndroidEmulator emulator = AndroidEmulatorBuilder.for32Bit().addBackendFactory(new Unicorn2Factory(true)).build()) {
            Memory memory = emulator.getMemory();
            memory.setLibraryResolver(new AndroidResolver(23));

            Module module = emulator.loadLibrary(LIBRARY);

            Set<String> names = new HashSet<>();
            for (Module.ImportedSymbol symbol : module.getImportedSymbols()) {
                assertSame(symbol, module.findImportedSymbolByRelocationAddress(symbol.relocationAddress));
                names.add(symbol.symbolName);
            }
            assertFalse(names.isEmpty());
            assertTrue(names.contains("malloc"));
            assertTrue(names.contains("strlen"));
        }
    }

    /** src/test/native/android/plt_only.c, whose dynamic section does not tell the size of a relocation. */
    @Test
    public void relocationsOfThePltOnly() throws Exception {
        for (String abi : new String[]{"arm64-v8a", "armeabi-v7a"}) {
            AndroidEmulatorBuilder builder = abi.startsWith("arm64") ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
            try (AndroidEmulator emulator = builder.addBackendFactory(new Unicorn2Factory(true)).build()) {
                emulator.getMemory().setLibraryResolver(new AndroidResolver(23));
                Module module = emulator.loadLibrary(new File("src/test/native/android/libs/" + abi + "/libplt_only.so"));
                assertEquals(abi, 5, module.callFunction(emulator, "call_abs", -4).intValue());
            }
        }
    }

}
