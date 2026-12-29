package com.github.unidbg.linux;

import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.linux.file.SimpleFileIO;
import net.fornwall.jelf.ElfFile;
import net.fornwall.jelf.ElfSection;
import net.fornwall.jelf.ElfSymbol;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.util.HashMap;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

/**
 * The linker of Android 16 that a process has mapped, and what native code finds in its memory. The functions are in
 * src/test/native/android/linker.c.
 */
public class LinkerTest extends NativeLibraryTest {

    private static final String PLUGINS = "/data/local/plugins/";

    public LinkerTest() {
        super("linker");
    }

    @Override
    protected FileResult<AndroidFileIO> resolve(String path, int oflags) {
        return path.startsWith(PLUGINS) ? FileResult.success(new SimpleFileIO(oflags,
                new File("src/test/native/android/libs/arm64-v8a", path.substring(PLUGINS.length())), path)) : null;
    }

    @Test
    public void systemPrograms() throws IOException {
        checkAndroid16(11111, "system_programs");
    }

    @Test
    public void debuggerList() throws IOException {
        checkAndroid16(111111, "debugger_list");
    }

    @Test
    public void iterateLinker() throws IOException {
        checkAndroid16(111, "iterate_linker");
    }

    @Test
    public void linkerFunctions() throws IOException {
        checkAndroid16(111111, "linker_functions");
    }

    @Test
    public void listOfChild() throws IOException {
        checkAndroid16(11, "list_of_child");
    }

    /**
     * Those that are used by their address have to be where they are in the file.
     */
    @Test
    public void addresses() throws IOException {
        Map<String, Long> symbols = new HashMap<>();
        ElfSection table = ElfFile.fromBuffer(SystemProgram.LINKER.mapBuffer()).getSymbolTableSection();
        for (int i = 0; i < table.getNumberOfSymbols(); i++) {
            ElfSymbol symbol = table.getELFSymbol(i);
            if (symbol.getName() != null) {
                symbols.put(symbol.getName().replaceAll("\\.llvm\\..*", ""), symbol.value);
            }
        }
        Map<String, Integer> expected = new HashMap<>();
        expected.put("__dl__r_debug", SharedObjects.R_DEBUG);
        expected.put("__dl__ZL12r_debug_tail", SharedObjects.R_DEBUG_TAIL);
        expected.put("__dl__ZL6solist", SharedObjects.SOLIST);
        expected.put("__dl__ZL6somain", SharedObjects.SOMAIN);
        expected.put("__dl__ZL6sonext", SharedObjects.SONEXT);
        expected.put("__dl_notify_gdb_of_libraries", SharedObjects.NOTIFY_GDB_OF_LIBRARIES);
        expected.put("__dl_rtld_db_dlactivity", SharedObjects.DL_ACTIVITY);
        expected.forEach((name, address) -> assertEquals(name, Long.valueOf(address), symbols.get(name)));
    }

    /**
     * Neither does the kernel map a linker for a static program, nor is there another one than that.
     */
    @Test
    public void staticProgram() {
        for (BackendFactory factory : TestBackends.of(true)) {
            try (AndroidApp app = AndroidApp.builder(new File("src/test/native/android/libs/arm64-v8a/static_program")).addBackendFactory(factory).open()) {
                AndroidElfLoader loader = (AndroidElfLoader) app.getEmulator().getMemory();
                app.load();
                assertNull(loader.findModule(BionicLinker.NAME));
                assertNull(loader.findModule(SystemProgram.APP_PROCESS.getName()));
            }
        }
    }

}
