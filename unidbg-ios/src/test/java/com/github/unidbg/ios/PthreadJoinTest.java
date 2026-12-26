package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.unix.UnixEmulator;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * pthread_join of the iOS library, without ThreadJoin64. The source is src/test/native/pthread_join.c.
 */
public class PthreadJoinTest {

    private static final int RETURNS = 0;
    private static final int SLEEPS = 1;
    private static final int EXITS = 2;
    private static final int JOINS = 3;

    private Emulator<DarwinFileIO> emulator;
    private Module module;

    private void check(Runnable check) throws IOException {
        for (BackendFactory factory : new BackendFactory[]{new Unicorn2Factory(false), new DynarmicFactory(false)}) {
            try (Emulator<DarwinFileIO> emulator = DarwinEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
                this.emulator = emulator;
                Memory memory = emulator.getMemory();
                memory.setLibraryResolver(new DarwinResolver());
                emulator.getSyscallHandler().setEnableThreadDispatcher(true);
                module = memory.load(new File("src/test/resources/example_binaries/libpthread_join.dylib"));
                check.run();
            }
        }
    }

    private long call(String symbolName, Object... args) {
        return module.callFunction(emulator, symbolName, args).longValue();
    }

    /** More than one: a thread that ends destroys the semaphore the one that joined it before had cached. */
    @Test
    public void valueOfTheThread() throws IOException {
        check(() -> {
            for (int i = 1; i <= 20; i++) {
                assertEquals(0x100000000L + i, call("_join", RETURNS, i));
                assertEquals(i * 2, call("_join", SLEEPS, i));
                assertEquals(i * 3, call("_join", EXITS, i));
            }
        });
    }

    @Test
    public void joinInAThread() throws IOException {
        check(() -> {
            assertEquals(15, call("_join", JOINS, 7));
            assertEquals(17, call("_join", JOINS, 8));
        });
    }

    @Test
    public void threadAlreadyOver() throws IOException {
        check(() -> {
            assertEquals(0x100000005L, call("_join_finished", 5));
            assertEquals(0x100000006L, call("_join_finished", 6));
        });
    }

    @Test
    public void spinUntilTheThreadIsOver() throws IOException {
        check(() -> {
            assertEquals(10, call("_join_spinning", 5));
            assertEquals(12, call("_join_spinning", 6));
        });
    }

    @Test
    public void severalThreads() throws IOException {
        check(() -> {
            assertEquals((1 + 3 + 5 + 7) * 2 + (2 + 4 + 6) * 3, call("_join_many"));
            assertEquals((1 + 3 + 5 + 7) * 2 + (2 + 4 + 6) * 3, call("_join_many"));
        });
    }

    /** The errno of the main thread is still its own after another thread has set itself up. */
    @Test
    public void errnoOfEachThread() throws IOException {
        check(() -> {
            assertEquals(UnixEmulator.EBADF * 100 + UnixEmulator.ENOENT, call("_errno_of_each"));
            assertEquals(UnixEmulator.EBADF * 100 + UnixEmulator.ENOENT, call("_errno_of_each"));
        });
    }

    @Test
    public void dataOfEachThread() throws IOException {
        check(() -> assertEquals(0, call("_thread_data_of_each")));
    }

    /** A time slice has 100 ms, so 100 of them if the thread that waits used up its own. */
    @Test
    public void threadThatWaitsLetsTheOtherRun() throws IOException {
        check(() -> {
            for (int option = 0; option <= 5; option++) {
                long millis = call("_turns", option);
                assertTrue("option " + option + " took " + millis + " ms", millis < 3000);
            }
        });
    }

    @Test
    public void spinLock() throws IOException {
        check(() -> {
            long millis = call("_spin_locks");
            assertTrue("It took " + millis + " ms", millis >= 100 && millis < 3000);
        });
    }

    @Test
    public void threadSwitchWithoutAnotherThread() throws IOException {
        check(() -> {
            assertEquals(0, call("_switch_to_nobody", 0, 0));
            assertEquals(4, call("_switch_to_nobody", 6, 0)); // KERN_INVALID_ARGUMENT
            long begin = System.nanoTime();
            assertEquals(0, call("_switch_to_nobody", 2, 50)); // SWITCH_OPTION_WAIT
            assertTrue(System.nanoTime() - begin >= TimeUnit.MILLISECONDS.toNanos(50));
        });
    }

}
