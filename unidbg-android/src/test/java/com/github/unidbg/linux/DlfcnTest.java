package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.ArmSvc;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.arm.context.RegisterContext;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.ElfLibraryFile;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.LibraryFile;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.function.ToLongFunction;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/** The functions of libdl.so as native code calls them. The libraries are init_order.c and init_needed.c in src/test/native/android. */
public class DlfcnTest {

    private static final List<Integer> INIT_ORDER = Arrays.asList(1, 2, 11, 12);

    private AndroidEmulator emulator;
    private Module libdl;
    private final List<Integer> records = new ArrayList<>();

    @Test
    public void dlfcn64() throws IOException {
        check(AndroidEmulatorBuilder.for64Bit(), "arm64-v8a");
    }

    @Test
    public void dlfcn32() throws IOException {
        check(AndroidEmulatorBuilder.for32Bit(), "armeabi-v7a");
    }

    @Test
    public void load64() throws IOException {
        checkLoad(AndroidEmulatorBuilder.for64Bit(), "arm64-v8a");
    }

    @Test
    public void load32() throws IOException {
        checkLoad(AndroidEmulatorBuilder.for32Bit(), "armeabi-v7a");
    }

    private void checkLoad(AndroidEmulatorBuilder builder, String abi) throws IOException {
        try (AndroidEmulator emulator = build(builder, abi)) {
            emulator.getMemory().load(new File(getDirectory(abi), "libinit_order.so"));
            assertEquals(INIT_ORDER, records);
        }
    }

    private void check(AndroidEmulatorBuilder builder, String abi) throws IOException {
        try (AndroidEmulator emulator = build(builder, abi)) {
            Memory memory = emulator.getMemory();
            for (String name : new String[]{"libmissing.so", "lib" + String.join("", Collections.nCopies(300, "x")) + ".so"}) {
                assertEquals(0, call("dlopen", name, 0));
                UnidbgPointer error = UnidbgPointer.pointer(emulator, call("dlerror"));
                assertNotNull(error);
                assertEquals("dlopen failed: library \"" + name + "\" not found", error.getString(0));
                assertEquals(0, call("dlerror")); // only once
            }

            long handle = call("dlopen", "libinit_order.so", 0);
            Module module = memory.findModule("libinit_order.so");
            assertEquals(module.base, handle);
            assertEquals(0, call("dlerror"));
            assertEquals(INIT_ORDER, records);
            assertEquals(handle, call("dlopen", "libinit_order.so", 0));
            assertEquals(INIT_ORDER, records); // only once

            checkAddress();
            checkModules();

            assertEquals(0, call("dlclose", UnidbgPointer.pointer(emulator, handle)));
            assertEquals(0, call("dlclose", UnidbgPointer.pointer(emulator, handle)));
            assertNull(memory.findModule("libinit_order.so"));
            assertEquals(-1, (int) call("dlclose", UnidbgPointer.pointer(emulator, handle)));
        }
    }

    private void checkAddress() {
        Module needed = emulator.getMemory().findModule("libinit_needed.so");
        long address = needed.findSymbolByName("needed_value").getAddress();
        MemoryBlock block = emulator.getMemory().malloc(0x20, false);
        UnidbgPointer info = block.getPointer();
        int size = emulator.getPointerSize();
        assertEquals(1, call("dladdr", UnidbgPointer.pointer(emulator, address), info));
        assertTrue(info.getPointer(0).getString(0).endsWith("libinit_needed.so"));
        assertEquals(needed.base, info.getPointer(size).peer);
        assertEquals("needed_value", info.getPointer(size * 2L).getString(0));
        assertEquals(address, info.getPointer(size * 3L).peer);
        assertEquals(0, call("dladdr", UnidbgPointer.pointer(emulator, 0x1000), info));
        block.free();
    }

    /** Twice: once through all the modules, then until the callback returns something else than 0. */
    private void checkModules() {
        List<String> names = new ArrayList<>();
        int size = emulator.getPointerSize();
        long[] ret = new long[1];
        long callback = register(emulator -> {
            RegisterContext context = emulator.getContext();
            UnidbgPointer info = context.getPointerArg(0);
            assertEquals(size * 4, context.getIntArg(1));
            assertEquals(0x1234, context.getIntArg(2));
            UnidbgPointer base = info.getPointer(0);
            assertEquals(0x464c457f, base.getInt(0)); // the ELF header
            assertEquals(base.peer + (size == 8 ? 64 : 52), info.getPointer(size * 2L).peer); // the program headers follow
            assertEquals(base.getShort(size == 8 ? 56 : 44), info.getShort(size * 3L));
            names.add(info.getPointer(size).getString(0));
            return ret[0];
        });
        for (int i = 0; i < 2; i++) { // the memory for it is used again
            names.clear();
            call("dl_iterate_phdr", UnidbgPointer.pointer(emulator, callback), 0x1234);
            List<String> expected = new ArrayList<>();
            for (Module module : emulator.getMemory().getLoadedModules()) {
                expected.add(module.getLibraryFile().getPath());
            }
            assertEquals(expected, names);
        }

        names.clear();
        ret[0] = 1;
        call("dl_iterate_phdr", UnidbgPointer.pointer(emulator, callback), 0x1234);
        assertEquals(1, names.size());
    }

    private AndroidEmulator build(AndroidEmulatorBuilder builder, String abi) {
        emulator = builder.addBackendFactory(new Unicorn2Factory(false)).build();
        Memory memory = emulator.getMemory();
        memory.setLibraryResolver(new AndroidResolver(23) {
            @Override
            public LibraryFile resolveLibrary(Emulator<?> emulator, String libraryName) {
                File file = new File(getDirectory(abi), libraryName);
                return file.exists() ? new ElfLibraryFile(file, emulator.is64Bit()) : super.resolveLibrary(emulator, libraryName);
            }
        });
        libdl = memory.dlopen("libdl.so");
        assertNotNull(libdl);
        memory.dlopen("libc.so").registerSymbol("record", register(emulator -> {
            records.add(emulator.getContext().getIntArg(0));
            return 0;
        }));
        return emulator;
    }

    private static File getDirectory(String abi) {
        return new File("src/test/native/android/libs/" + abi);
    }

    private long call(String function, Object... args) {
        long address = emulator.getMemory().dlsym(libdl.base, function).getAddress();
        long ret = Module.emulateFunction(emulator, address, args).longValue();
        return emulator.is64Bit() ? ret : ret & 0xffffffffL;
    }

    private long register(ToLongFunction<Emulator<?>> function) {
        return emulator.getSvcMemory().registerSvc(emulator.is64Bit() ? new Arm64Svc() {
            @Override
            public long handle(Emulator<?> emulator) {
                return function.applyAsLong(emulator);
            }
        } : new ArmSvc() {
            @Override
            public long handle(Emulator<?> emulator) {
                return function.applyAsLong(emulator);
            }
        }).peer;
    }

}
