package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.Symbol;
import com.github.unidbg.arm.Arm64Hook;
import com.github.unidbg.arm.HookStatus;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.hook.HookListener;
import com.github.unidbg.memory.Memory;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;

/**
 * What the loader fixes up and exports, for the same library with dyld info, and with chained fixups and an exports
 * trie. The sources are in src/test/native, see build_fixups.sh.
 */
public class FixupsTest {

    private static final String DYLD_INFO = "libfixups.dylib";
    private static final String CHAINED = "libfixups_chained.dylib";
    private static final String PROVIDER = "libfixups_provider.dylib";

    private Emulator<DarwinFileIO> emulator;

    private interface Check {
        void run(String library);
    }

    private void check(List<String> libraries, Check check) throws IOException {
        for (String library : libraries) {
            for (BackendFactory factory : new BackendFactory[]{new Unicorn2Factory(false), new DynarmicFactory(false)}) {
                try (Emulator<DarwinFileIO> emulator = DarwinEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
                    this.emulator = emulator;
                    Memory memory = emulator.getMemory();
                    memory.setLibraryResolver(new DarwinResolver());
                    check.run(library);
                }
            }
        }
    }

    private void check(Check check) throws IOException {
        check(Arrays.asList(DYLD_INFO, CHAINED), check);
    }

    private Module load(String library) {
        return emulator.getMemory().load(new File("src/test/resources/example_binaries/" + library));
    }

    private long call(Module module, String symbolName, Object... args) {
        Symbol symbol = module.findSymbolByName(symbolName, false);
        assertNotNull(symbolName, symbol);
        return symbol.call(emulator, args).longValue();
    }

    @Test
    public void rebaseAndBind() throws IOException {
        check(library -> {
            Module module = load(library);
            assertEquals(1, call(module, "_rebases"));
            assertEquals(1, call(module, "_binds"));
            assertEquals(1, call(module, "_binds_self"));
        });
    }

    @Test
    public void exports() throws IOException {
        check(library -> {
            Module module = load(library);
            assertEquals("not the static function of this name", 2, call(module, "_same_name", 1));
            assertEquals(101, call(module, "_call_static", 1));
            assertEquals("the function the resolver picks", 77, call(module, "_picked"));
            assertEquals("exported again from libSystem", 5, call(module, "_strlen", "hello"));
        });
    }

    /** The functions that are not exported can only be found when there is an exports trie. */
    @Test
    public void localFunctions() throws IOException {
        check(Collections.singletonList(DYLD_INFO), library -> assertNull(load(library).findSymbolByName("_picked_function", false)));
        check(Collections.singletonList(CHAINED), library -> assertEquals(77, call(load(library), "_picked_function")));
    }

    @Test
    public void flatLookup() throws IOException {
        check(library -> {
            load(PROVIDER);
            assertEquals(501, call(load(library), "_calls_provided"));
        });
    }

    /** What is not there yet is bound once a library that has it is loaded, and the hook listeners see it then. */
    @Test
    public void providerLoadedLater() throws IOException {
        check(library -> {
            List<String> hooked = new ArrayList<>();
            emulator.getMemory().addHookListener((svcMemory, libraryName, symbolName, old) -> {
                if (PROVIDER.equals(libraryName)) {
                    hooked.add(symbolName);
                }
                return 0;
            });
            Module module = load(library);
            load(PROVIDER);
            assertEquals(501, call(module, "_calls_provided"));
            assertEquals(Collections.singletonList("_provided"), hooked);
        });
    }

    /** The address of a hook gets the addend, and the hook gets the address of the function without it. */
    @Test
    public void hookOfEncodedPointer() throws IOException {
        check(library -> {
            List<String> called = new ArrayList<>();
            emulator.getMemory().addHookListener((svcMemory, libraryName, symbolName, old) -> !"_strlen".equals(symbolName) ? 0 : svcMemory.registerSvc(new Arm64Hook() {
                @Override
                protected HookStatus hook(Emulator<?> emulator) {
                    called.add(emulator.getContext().getPointerArg(0).getString(0));
                    return HookStatus.RET(emulator, old);
                }
            }).peer);
            assertEquals(6, call(load(library), "_calls_encoded"));
            assertEquals("the other calls are those of the system libraries", 1, Collections.frequency(called, "hooked"));
        });
    }

    @Test
    public void threadLocals() throws IOException {
        check(library -> {
            emulator.getSyscallHandler().setEnableThreadDispatcher(true);
            Module module = load(library);
            assertEquals("the initial values, in each thread", 15020603, call(module, "_thread_locals"));
            assertEquals("a new thread starts with them again", 15020706, call(module, "_thread_locals"));
        });
    }

    /**
     * The bootstrap needs libobjc, so the file is an image that dyld already has.
     */
    @Test
    public void sameInstallPath() throws IOException {
        check(Collections.singletonList("libobjc.A.dylib"), library -> {
            Module module = emulator.getMemory().load(new File("src/main/resources/ios/7.1/usr/lib/" + library), true);
            assertNull(emulator.getFailure());
            assertSame(module, emulator.getMemory().findModuleByAddress(module.base));
            assertEquals(1, emulator.getMemory().getLoadedModules().stream().filter(m -> library.equals(m.name)).count());
        });
    }

}
