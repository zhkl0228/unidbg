package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.Arm64Hook;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.ArmHook;
import com.github.unidbg.arm.ArmSvc;
import com.github.unidbg.arm.HookStatus;
import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.SystemPropertyHook;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.virtualmodule.VirtualModule;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.util.Collections;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

/** What the loader writes to the slots of functions. In src/test/native/android/relocations.c. */
public class RelocationsTest {

    private AndroidEmulator emulator;

    private interface Check {
        void run();
    }

    private void check(Check check) throws IOException {
        for (boolean is64Bit : new boolean[]{true, false}) {
            for (BackendFactory factory : TestBackends.of(is64Bit)) {
                AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
                try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
                    this.emulator = emulator;
                    emulator.getMemory().setLibraryResolver(new AndroidResolver(23));
                    check.run();
                }
            }
        }
    }

    private Module load() {
        return load("relocations");
    }

    private Module load(String name) {
        return loadFile("lib" + name + ".so");
    }

    private Module loadFile(String name) {
        return emulator.loadLibrary(new File("src/test/native/android/libs/" + (emulator.is64Bit() ? "arm64-v8a" : "armeabi-v7a") + "/" + name));
    }

    private int call(Module module, String function, Object... args) {
        return module.callFunction(emulator, function, args).intValue();
    }

    @Test
    public void missingFunctionIsNamed() throws IOException {
        check(() -> {
            Module module = load();
            assertEquals(5, call(module, "call_nothing", 4));

            call(module, "call_missing", 4);
            String message = emulator.getFailure().getMessage();
            assertTrue(message, message.contains("librelocations.so calls missing_function, which no loaded library has"));
        });
    }

    /** As the function of a library that unidbg does not have can be given. */
    @Test
    public void missingFunctionOfVirtualModule() throws IOException {
        check(() -> {
            new VirtualModule<Void>(emulator, "libmissing.so") {
                @Override
                protected void onInitialize(Emulator<?> emulator, Void extra, Map<String, UnidbgPointer> symbols) {
                    symbols.put("missing_function", emulator.getSvcMemory().registerSvc(emulator.is64Bit() ? new Arm64Svc() {
                        @Override
                        public long handle(Emulator<?> emulator) {
                            return twice(emulator);
                        }
                    } : new ArmSvc() {
                        @Override
                        public long handle(Emulator<?> emulator) {
                            return twice(emulator);
                        }
                    }));
                }
            }.register(emulator.getMemory());
            assertEquals(9, call(load(), "call_missing", 4));
        });
    }

    private static long twice(Emulator<?> emulator) {
        return emulator.getContext().getIntArg(0) * 2L;
    }

    /** The address of a hook gets the addend, as that of the function it replaces. */
    @Test
    public void hookOfEncodedPointer() throws IOException {
        check(() -> {
            SystemPropertyHook propertyHook = new SystemPropertyHook(emulator);
            propertyHook.setPropertyProvider(Collections.singletonMap("ro.product.brand", "unidbg")::get);
            emulator.getMemory().addHookListener(propertyHook);
            Module module = load();
            MemoryBlock value = emulator.getMemory().malloc(SystemPropertyHook.PROP_VALUE_MAX, true);
            assertEquals(6, call(module, "call_encoded", "ro.product.brand", value.getPointer()));
            assertEquals("unidbg", value.getPointer().getString(0));
            assertEquals("from the hooked function", 3, call(module, "call_encoded", "ro.build.version.codename", value.getPointer()));
            assertEquals("REL", value.getPointer().getString(0));
        });
    }

    @Test
    public void hookOfOwnEncodedPointer() throws IOException {
        check(() -> {
            AtomicInteger count = new AtomicInteger();
            emulator.getMemory().addHookListener((svcMemory, libraryName, symbolName, old) -> !"call_nothing".equals(symbolName) ? 0 : svcMemory.registerSvc(emulator.is64Bit() ? new Arm64Hook() {
                @Override
                protected HookStatus hook(Emulator<?> emulator) {
                    count.incrementAndGet();
                    return HookStatus.RET(emulator, old);
                }
            } : new ArmHook() {
                @Override
                protected HookStatus hook(Emulator<?> emulator) {
                    count.incrementAndGet();
                    return HookStatus.RET(emulator, old);
                }
            }).peer);
            assertEquals(5, call(load(), "call_encoded_own", 4));
            assertEquals(1, count.get());
        });
    }

    @Test
    public void packedRelativeRelocations() throws IOException {
        check(() -> {
            for (String name : new String[]{"relr", "android_relr"}) {
                assertEquals(name, 11, call(load(name), "relative_pointers"));
            }
        });
    }

    @Test
    public void weakSymbolOfNoLibrary() throws IOException {
        check(() -> assertEquals(0, call(load(), "is_weak_there")));
    }


    /** A library gets the version of a function that it asks for, not the default one. */
    @Test
    public void symbolVersions() throws IOException {
        check(() -> {
            Module module = load("version_user");
            assertEquals(1243, call(module, "call_versions"));
        });
    }

    /** The linker of a device fails then. */
    @Test
    public void missingSymbolVersion() throws IOException {
        check(() -> assertEquals(2, call(load("version_user"), "call_missing_version")));
    }

    /** A function without a default version is there for a library that asks for its version. */
    @Test
    public void obsoleteSymbol() throws IOException {
        check(() -> {
            Module module = load("symbol_versions");
            assertNull(emulator.getMemory().dlsym(module.base, "obsolete"));
            Symbol symbol = module.findSymbolByName("obsolete");
            assertEquals(4, symbol.call(emulator).intValue());
        });
    }

    /** The program is loaded after the library, which has three relocations for the function. */
    @Test
    public void interposition() throws IOException {
        check(() -> {
            assertEquals(1, call(load("interposition"), "call"));
            assertEquals(222, call(loadFile("interposition_program"), "call_all"));
        });
    }
}
