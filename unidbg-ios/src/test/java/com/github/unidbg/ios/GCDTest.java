package com.github.unidbg.ios;

import com.github.unidbg.arm.backend.BackendFactory;
import org.junit.Test;

import java.io.File;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * Blocks on the queues of libdispatch, and its timers. The source is src/test/native/gcd.c.
 */
public class GCDTest {

    private DarwinApp app;

    private void check(Runnable check) {
        for (BackendFactory factory : AbstractNativeTest.backendFactories()) {
            try (DarwinApp app = DarwinApp.builder(new File(AbstractNativeTest.BINARIES, "libgcd.dylib")).addBackendFactory(factory).open()) {
                this.app = app;
                app.load();
                check.run();
            }
        }
    }

    private int call(String function, Object... args) {
        return app.call(function, args).intValue();
    }

    /** More than one: a thread that has run out of blocks is used again. */
    @Test(timeout = 60000)
    public void globalQueue() {
        check(() -> {
            for (int i = 1; i <= 20; i++) {
                assertEquals(i * 2 + 1, call("async", i));
            }
            assertEquals(5050, call("async_many", 100));
        });
    }

    @Test(timeout = 60000)
    public void group() {
        check(() -> assertEquals(1, call("group_waits")));
    }

    @Test(timeout = 60000)
    public void blockThatWaitsForTheNext() {
        check(() -> {
            assertEquals(21, call("async_wait_for_each_other"));
            assertEquals(21, call("async_wait_for_each_other"));
        });
    }

    @Test(timeout = 60000)
    public void serialQueue() {
        check(() -> {
            assertEquals(1234, call("serial"));
            assertEquals(1234, call("serial"));
        });
    }

    @Test(timeout = 60000)
    public void after() {
        check(() -> {
            for (int ms : new int[]{100, 30}) {
                int took = call("after", ms);
                assertTrue("after " + ms + "ms: " + took, took >= ms - 1 && took < ms + 2000);
            }
            assertEquals(21, call("after_order", 300, 50));
            assertEquals(12, call("after_order", 50, 300));
        });
    }

    /** The connection becomes invalid: nothing waits for an answer that never comes. */
    @Test(timeout = 60000)
    public void serviceThatIsNotThere() {
        check(() -> {
            assertEquals(1, call("connect_to_no_service"));
            assertEquals(1, call("connect_to_no_service"));
        });
    }

}
