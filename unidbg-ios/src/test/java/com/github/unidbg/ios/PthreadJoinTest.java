package com.github.unidbg.ios;

import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.unix.UnixEmulator;
import org.junit.Test;

import java.io.File;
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

    private DarwinApp app;

    private void check(Runnable check) {
        for (BackendFactory factory : AbstractNativeTest.backendFactories()) {
            try (DarwinApp app = DarwinApp.builder(new File(AbstractNativeTest.BINARIES, "libpthread_join.dylib")).addBackendFactory(factory).open()) {
                this.app = app;
                app.load();
                check.run();
            }
        }
    }

    private long call(String function, Object... args) {
        return app.call(function, args).longValue();
    }

    /** More than one: a thread that ends destroys the semaphore the one that joined it before had cached. */
    @Test
    public void valueOfTheThread() {
        check(() -> {
            for (int i = 1; i <= 20; i++) {
                assertEquals(0x100000000L + i, call("join", RETURNS, i));
                assertEquals(i * 2, call("join", SLEEPS, i));
                assertEquals(i * 3, call("join", EXITS, i));
            }
        });
    }

    @Test
    public void joinInAThread() {
        check(() -> {
            assertEquals(15, call("join", JOINS, 7));
            assertEquals(17, call("join", JOINS, 8));
        });
    }

    @Test
    public void threadAlreadyOver() {
        check(() -> {
            assertEquals(0x100000005L, call("join_finished", 5));
            assertEquals(0x100000006L, call("join_finished", 6));
        });
    }

    @Test
    public void spinUntilTheThreadIsOver() {
        check(() -> {
            assertEquals(10, call("join_spinning", 5));
            assertEquals(12, call("join_spinning", 6));
        });
    }

    @Test
    public void severalThreads() {
        check(() -> {
            assertEquals((1 + 3 + 5 + 7) * 2 + (2 + 4 + 6) * 3, call("join_many"));
            assertEquals((1 + 3 + 5 + 7) * 2 + (2 + 4 + 6) * 3, call("join_many"));
        });
    }

    /** The errno of the main thread is still its own after another thread has set itself up. */
    @Test
    public void errnoOfEachThread() {
        check(() -> {
            assertEquals(UnixEmulator.EBADF * 100 + UnixEmulator.ENOENT, call("errno_of_each"));
            assertEquals(UnixEmulator.EBADF * 100 + UnixEmulator.ENOENT, call("errno_of_each"));
        });
    }

    @Test
    public void dataOfEachThread() {
        check(() -> assertEquals(0, call("thread_data_of_each")));
    }

    /** A time slice has 100 ms, so 100 of them if the thread that waits used up its own. */
    @Test
    public void threadThatWaitsLetsTheOtherRun() {
        check(() -> {
            for (int option = 0; option <= 5; option++) {
                long millis = call("turns", option);
                assertTrue("option " + option + " took " + millis + " ms", millis < 3000);
            }
        });
    }

    @Test
    public void spinLock() {
        check(() -> {
            long millis = call("spin_locks");
            assertTrue("It took " + millis + " ms", millis >= 100 && millis < 3000);
        });
    }

    @Test
    public void threadSwitchWithoutAnotherThread() {
        check(() -> {
            assertEquals(0, call("switch_to_nobody", 0, 0));
            assertEquals(4, call("switch_to_nobody", 6, 0)); // KERN_INVALID_ARGUMENT
            long begin = System.nanoTime();
            assertEquals(0, call("switch_to_nobody", 2, 50)); // SWITCH_OPTION_WAIT
            assertTrue(System.nanoTime() - begin >= TimeUnit.MILLISECONDS.toNanos(50));
        });
    }

}
