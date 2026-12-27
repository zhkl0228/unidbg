package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.ipa.SymbolResolver;
import com.github.unidbg.memory.Memory;
import org.junit.Test;

import java.io.File;
import java.io.IOException;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * Blocks on the queues of libdispatch, and its timers. The source is src/test/native/gcd.c.
 */
public class GCDTest {

    private Emulator<DarwinFileIO> emulator;
    private Module module;

    private boolean threads = true, symbolResolver;

    private void check(Runnable check) throws IOException {
        for (BackendFactory factory : new BackendFactory[]{new Unicorn2Factory(false), new DynarmicFactory(false)}) {
            try (Emulator<DarwinFileIO> emulator = DarwinEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
                this.emulator = emulator;
                Memory memory = emulator.getMemory();
                memory.setLibraryResolver(new DarwinResolver());
                emulator.getSyscallHandler().setEnableThreadDispatcher(threads);
                if (symbolResolver) {
                    memory.addHookListener(new SymbolResolver(emulator));
                }
                module = memory.load(new File("src/test/resources/example_binaries/libgcd.dylib"));
                check.run();
            }
        }
    }

    private int call(String symbolName, Object... args) {
        return module.callFunction(emulator, symbolName, args).intValue();
    }

    /** More than one: a thread that has run out of blocks is used again. */
    @Test(timeout = 60000)
    public void globalQueue() throws IOException {
        check(() -> {
            for (int i = 1; i <= 20; i++) {
                assertEquals(i * 2 + 1, call("_async", i));
            }
            assertEquals(5050, call("_async_many", 100));
        });
    }

    @Test(timeout = 60000)
    public void group() throws IOException {
        check(() -> assertEquals(1, call("_group_waits")));
        symbolResolver = true;
        check(() -> assertEquals(1, call("_group_waits")));
    }

    /** SymbolResolver has the blocks run at once then. */
    @Test(timeout = 60000)
    public void groupWithoutThreads() throws IOException {
        threads = false;
        symbolResolver = true;
        check(() -> assertEquals(5050, call("_async_many", 100)));
    }

    @Test(timeout = 60000)
    public void blockThatWaitsForTheNext() throws IOException {
        check(() -> {
            assertEquals(21, call("_async_wait_for_each_other"));
            assertEquals(21, call("_async_wait_for_each_other"));
        });
    }

    @Test(timeout = 60000)
    public void serialQueue() throws IOException {
        check(() -> {
            assertEquals(1234, call("_serial"));
            assertEquals(1234, call("_serial"));
        });
    }

    @Test(timeout = 60000)
    public void after() throws IOException {
        check(() -> {
            for (int ms : new int[]{100, 30}) {
                int took = call("_after", ms);
                assertTrue("after " + ms + "ms: " + took, took >= ms - 1 && took < ms + 2000);
            }
            assertEquals(21, call("_after_order", 300, 50));
            assertEquals(12, call("_after_order", 50, 300));
        });
    }

    /** The connection becomes invalid: nothing waits for an answer that never comes. */
    @Test(timeout = 60000)
    public void serviceThatIsNotThere() throws IOException {
        check(() -> {
            assertEquals(1, call("_connect_to_no_service"));
            assertEquals(1, call("_connect_to_no_service"));
        });
    }

}
