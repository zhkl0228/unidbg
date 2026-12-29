package com.github.unidbg.linux;

import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidApp;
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
    public void relocatedImportsAreRecorded() {
        try (AndroidApp app = AndroidApp.open(LIBRARY)) {
            Module module = app.load();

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
    public void relocationsOfThePltOnly() {
        for (String abi : new String[]{"arm64-v8a", "armeabi-v7a"}) {
            try (AndroidApp app = NativeLibraryTest.builder("plt_only", abi, new Unicorn2Factory(false)).open()) {
                app.load();
                assertEquals(abi, 5, app.call("call_abs", -4).intValue());
            }
        }
    }

}
