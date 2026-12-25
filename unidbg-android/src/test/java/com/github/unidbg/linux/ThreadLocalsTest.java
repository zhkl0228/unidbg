package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Test;

import java.io.File;
import java.io.IOException;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * The thread local variables of ELF and the functions that a resolver picks, in libraries and in a program built for
 * Android 10, see thread_locals.c and thread_locals_program.c.
 */
public class ThreadLocalsTest extends NativeLibraryTest {

    public ThreadLocalsTest() {
        super("thread_locals");
    }

    @Test
    public void values() throws IOException {
        check(1111, "values");
    }

    @Test
    public void threads() throws IOException {
        check(11111, "threads");
    }

    @Test
    public void ofAnotherLibrary() throws IOException {
        check(111, "of_another_library");
    }

    /** A thread that loads a library keeps its variables */
    @Test
    public void libraryOfThread() throws IOException {
        check(111, "library_of_thread");
    }

    @Test
    public void symbol() throws IOException {
        check(11, "symbol");
    }

    @Test
    public void missingVariable() throws IOException {
        check64(1, "missing_variable");
    }

    @Test
    public void functions() throws IOException {
        check(1111, "functions");
    }

    private interface Check {
        void check(AndroidEmulator emulator, String libs) throws IOException;
    }

    private static void check(Check check) throws IOException {
        for (BackendFactory factory : new BackendFactory[]{new Unicorn2Factory(false), new DynarmicFactory(false)}) {
            for (boolean is64Bit : new boolean[]{true, false}) {
                AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
                try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
                    emulator.getMemory().setLibraryResolver(new AndroidResolver(23));
                    emulator.getSyscallHandler().setEnableThreadDispatcher(true);
                    check.check(emulator, "src/test/native/android/libs/" + (is64Bit ? "arm64-v8a/" : "armeabi-v7a/"));
                }
            }
        }
    }

    @Test
    public void program() throws IOException {
        check((emulator, libs) -> {
            Module module = emulator.getMemory().load(new File(libs, "thread_locals_program"));
            assertEquals(111111, module.callFunction(emulator, "program_values").intValue());
            emulator.getMemory().setErrno(5);
            Module libc = emulator.getMemory().findModule("libc.so");
            assertEquals(5, UnidbgPointer.pointer(emulator, libc.callFunction(emulator, "__errno")).getInt(0));
        });
    }

    /** The libc.so of Android 4.4 has other data there */
    @Test
    public void programOnKitKat() throws IOException {
        for (BackendFactory factory : new BackendFactory[]{new Unicorn2Factory(false), new DynarmicFactory(false)}) {
            try (AndroidEmulator emulator = AndroidEmulatorBuilder.for32Bit().addBackendFactory(factory).build()) {
                emulator.getMemory().setLibraryResolver(new AndroidResolver(19));
                UnsupportedOperationException e = assertThrows(UnsupportedOperationException.class,
                        () -> emulator.getMemory().load(new File("src/test/native/android/libs/armeabi-v7a/thread_locals_program")));
                assertTrue(e.getMessage(), e.getMessage().contains("Android 4.4"));
            }
        }
    }

    /** The main thread keeps what it stored to the variables of a library when a program is loaded after it */
    @Test
    public void programAfterLibrary() throws IOException {
        check((emulator, libs) -> {
            Module library = emulator.getMemory().load(new File(libs, "libthread_locals.so"));
            UnidbgPointer.pointer(emulator, library.findSymbolByName("variable", false).getAddress()).setInt(0, 6);
            Module program = emulator.getMemory().load(new File(libs, "thread_locals_program"));
            assertEquals(6, UnidbgPointer.pointer(emulator, library.findSymbolByName("variable", false).getAddress()).getInt(0));
            assertEquals(111111, program.callFunction(emulator, "program_values").intValue());
        });
    }

    @Test
    public void missingVariableIsNamed() throws IOException {
        check((emulator, libs) -> {
            Module module = emulator.getMemory().load(new File(libs, "libthread_locals_missing.so"));
            module.callFunction(emulator, "get_nowhere");
            String message = emulator.getFailure().getMessage();
            assertTrue(message, message.contains("libthread_locals_missing.so uses nowhere, which no loaded library has"));
        });
    }

    /** As the libc.so of Android 11 and later has it: a library that starts with the program has such a place */
    @Test
    public void fixedPlace() throws IOException {
        check((emulator, libs) -> {
            Module module = emulator.getMemory().load(new File(libs, "libthread_locals_fixed.so"));
            assertEquals(5, module.callFunction(emulator, "get_fixed").intValue());
            module.callFunction(emulator, "set_fixed", 6);
            Module library = emulator.getMemory().load(new File(libs, "libthread_locals.so"));
            assertEquals(1111, library.callFunction(emulator, "values").intValue());
            assertEquals(6, module.callFunction(emulator, "get_fixed").intValue());
        });
    }

    /** The linker of a device refuses it too */
    @Test
    public void fixedPlaceAfterStart() throws IOException {
        for (String first : new String[]{"thread_locals_program", "libthread_locals.so"}) {
            check((emulator, libs) -> {
                emulator.getMemory().load(new File(libs, first));
                UnsupportedOperationException e = assertThrows(UnsupportedOperationException.class,
                        () -> emulator.getMemory().load(new File(libs, "libthread_locals_fixed.so")));
                assertTrue(e.getMessage(), e.getMessage().contains("IE access model"));
            });
        }
    }

    private static long getMappedSize(AndroidEmulator emulator) {
        long size = 0;
        for (MemoryMap map : emulator.getMemory().getMemoryMap()) {
            size += map.size;
        }
        return size;
    }

    /** The variables of a thread go with it, and those of a library when it is unloaded */
    @Test
    public void memoryIsFreed() throws IOException {
        check((emulator, libs) -> {
            Module module = emulator.getMemory().load(new File(libs, "libthread_locals.so"));
            module.callFunction(emulator, "threads");
            long size = getMappedSize(emulator);
            module.callFunction(emulator, "threads");
            assertEquals(size, getMappedSize(emulator));
        });
        check((emulator, libs) -> {
            emulator.getMemory().load(new File(libs, "libthread_locals_missing.so")); // with the system libraries
            long size = getMappedSize(emulator);
            for (int i = 0; i < 2; i++) {
                Module module = emulator.getMemory().load(new File(libs, "libthread_locals_needed.so"));
                UnidbgPointer variable = UnidbgPointer.pointer(emulator, module.callFunction(emulator, "needed_variable_address").longValue() & (emulator.is64Bit() ? -1L : 0xffffffffL));
                assertEquals(7, variable.getInt(0));
                variable.setInt(0, 8);
                assertTrue(emulator.getMemory().dlclose(module.base));
                assertEquals(size, getMappedSize(emulator));
            }
        });
    }

    /** What Java code finds by name is what native code uses */
    @Test
    public void symbolsForJava() throws IOException {
        check((emulator, libs) -> {
            Module module = emulator.getMemory().load(new File(libs, "libthread_locals.so"));
            Symbol variable = module.findSymbolByName("variable", false);
            assertEquals(5, UnidbgPointer.pointer(emulator, variable.getAddress()).getInt(0));
            module.callFunction(emulator, "values");
            assertEquals(50, UnidbgPointer.pointer(emulator, variable.getAddress()).getInt(0));

            Symbol function = module.findSymbolByName("exported", false);
            assertEquals(2, function.call(emulator).intValue());
            UnidbgPointer pointer = UnidbgPointer.pointer(emulator, module.findSymbolByName("exported_pointer", false).getAddress());
            assertEquals(pointer.getPointer(0), UnidbgPointer.pointer(emulator, function.getAddress()));
        });
    }

    /** A hook gets the function that the resolver picked, and counts for all uses of the symbol */
    @Test
    public void hookedFunction() throws IOException {
        check((emulator, libs) -> {
            long[] old = new long[1];
            emulator.getMemory().addHookListener((svcMemory, libraryName, symbolName, address) -> {
                if ("needed_function".equals(symbolName)) {
                    old[0] = address;
                }
                return 0;
            });
            emulator.getMemory().load(new File(libs, "libthread_locals.so"));
            assertNotEquals(0, old[0]);
            assertEquals(21, Module.emulateFunction(emulator, old[0]).intValue());
        });
    }

}
