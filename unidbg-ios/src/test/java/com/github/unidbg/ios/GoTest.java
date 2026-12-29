package com.github.unidbg.ios;

import com.github.unidbg.arm.backend.BackendFactory;
import org.junit.Test;

import java.io.File;

import static org.junit.Assert.assertEquals;

/**
 * A library that is written in Go, src/test/native/go. An initializer starts its runtime, which has threads of its own.
 */
public class GoTest {

    @Test
    public void library() {
        for (BackendFactory factory : AbstractNativeTest.backendFactories()) {
            try (DarwinApp app = DarwinApp.builder(new File(AbstractNativeTest.BINARIES, "libgo_library.dylib")).addBackendFactory(factory).open()) {
                app.load();
                assertEquals("ios", app.call("go_started").getString());
                assertEquals(4950, app.call("go_routines", 100).longValue());
                assertEquals("runtime error: invalid memory address or nil pointer dereference", app.call("go_panic", 0).getString());
            }
        }
    }

}
