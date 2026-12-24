package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.ArmSvc;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Test;

import java.io.File;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

/** Symbols added to a module with registerSymbol, and dlvsym. The library is src/test/native/android/symbols.c. */
public class RegisterSymbolTest {

    @Test
    public void symbols64() throws Exception {
        check(AndroidEmulatorBuilder.for64Bit(), "arm64-v8a");
    }

    @Test
    public void symbols32() throws Exception {
        check(AndroidEmulatorBuilder.for32Bit(), "armeabi-v7a");
    }

    private void check(AndroidEmulatorBuilder builder, String abi) throws Exception {
        try (AndroidEmulator emulator = builder.addBackendFactory(new Unicorn2Factory(false)).build()) {
            Memory memory = emulator.getMemory();
            memory.setLibraryResolver(new AndroidResolver(23));
            Module libc = memory.dlopen("libc.so");
            long added = addFunction(emulator.getSvcMemory(), emulator.is64Bit()).peer;
            assertNull(libc.findSymbolByName("added_function"));
            libc.registerSymbol("added_function", added);

            assertEquals(added, libc.findSymbolByName("added_function", false).getAddress());
            assertEquals(added, memory.dlsym(libc.base, "added_function").getAddress());
            assertEquals(added, memory.dlsym(0, "added_function").getAddress());

            Module module = memory.load(new File("src/test/native/android/libs/" + abi + "/libsymbols.so"));
            assertEquals(added, module.findSymbolByName("added_function").getAddress()); // from what it depends on
            assertEquals(42, module.callFunction(emulator, "call_added_function", 41).intValue());
            UnidbgPointer handle = UnidbgPointer.pointer(emulator, libc.base);
            assertEquals(added, call(emulator, module, "find_symbol", handle, "added_function"));
            assertEquals(0, call(emulator, module, "find_symbol", handle, "missing_function"));

            long malloc = libc.findSymbolByName("malloc").getAddress();
            assertEquals(malloc, call(emulator, module, "find_symbol", handle, "malloc"));
            assertEquals(malloc, call(emulator, module, "find_symbol_version", handle, "malloc", "LIBC"));

            libc.registerSymbol("malloc", added); // only what is linked from now on uses it
            assertEquals(malloc, libc.findSymbolByName("malloc").getAddress());
        }
    }

    private static long call(AndroidEmulator emulator, Module module, String function, Object... args) {
        long ret = module.callFunction(emulator, function, args).longValue();
        return emulator.is64Bit() ? ret : ret & 0xffffffffL;
    }

    /** Returns its argument plus one. */
    private static UnidbgPointer addFunction(SvcMemory memory, boolean is64Bit) {
        return memory.registerSvc(is64Bit ? new Arm64Svc() {
            @Override
            public long handle(Emulator<?> emulator) {
                return emulator.getContext().getIntArg(0) + 1;
            }
        } : new ArmSvc() {
            @Override
            public long handle(Emulator<?> emulator) {
                return emulator.getContext().getIntArg(0) + 1;
            }
        });
    }

}
