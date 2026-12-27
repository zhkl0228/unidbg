package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.memory.Memory;
import org.junit.Rule;
import org.junit.rules.Timeout;

import java.io.File;
import java.io.IOException;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertEquals;

/**
 * Calls the functions of a library in src/test/native/android, which give a number that is the one they give on Linux, on
 * the backends of {@link TestBackends}, 32-bit and 64-bit.
 */
abstract class NativeLibraryTest {

    private final String library;

    NativeLibraryTest(String library) {
        this.library = library;
    }

    @Rule
    public final Timeout timeout = new Timeout(2, TimeUnit.MINUTES);

    private Class<? extends BackendFactory> skipped;

    /**
     * The test does without this backend, which cannot do what it takes.
     */
    final void skip(Class<? extends BackendFactory> skipped) {
        this.skipped = skipped;
    }

    final void check(int expected, String function) throws IOException {
        check64(expected, function);
        check32(expected, function);
    }

    final void check32(int expected, String function) throws IOException {
        check32(expected, function, 23);
        check32(expected, function, 19);
    }

    final void check32(int expected, String function, int sdk) throws IOException {
        for (BackendFactory factory : TestBackends.of(false)) {
            check(expected, function, AndroidEmulatorBuilder.for32Bit(), factory, sdk, "armeabi-v7a");
        }
    }

    /**
     * For what Android 4.4 does otherwise.
     */
    final void checkSinceAndroid6(int expected, String function) throws IOException {
        check64(expected, function);
        check32(expected, function, 23);
    }

    final void check64(int expected, String function) throws IOException {
        checkAndroid6(expected, function);
        checkAndroid16(expected, function);
    }

    private void checkAndroid6(int expected, String function) throws IOException {
        for (BackendFactory factory : TestBackends.of(true)) {
            check(expected, function, AndroidEmulatorBuilder.for64Bit(), factory, 23, "arm64-v8a");
        }
    }

    /**
     * For what Android 16 does otherwise.
     */
    final void checkBeforeAndroid16(int expected, String function) throws IOException {
        checkAndroid6(expected, function);
        check32(expected, function);
    }

    /**
     * The libraries of Android 16 are for 64-bit code only.
     */
    final void checkAndroid16(int expected, String function) throws IOException {
        for (BackendFactory factory : TestBackends.of(true)) {
            check(expected, function, AndroidEmulatorBuilder.for64Bit(), factory, 36, "arm64-v8a");
        }
    }

    /**
     * What an {@link com.github.unidbg.file.IOResolver} of the test gives.
     */
    protected FileResult<AndroidFileIO> resolve(String path, int oflags) {
        return null;
    }

    /**
     * Sets up an emulator before it loads the library.
     */
    protected void configure(AndroidEmulator emulator) {
    }

    /**
     * Prepares the library before its function is called.
     */
    protected void prepare(AndroidEmulator emulator, Module module) {
    }

    private void check(int expected, String function, AndroidEmulatorBuilder builder, BackendFactory factory, int sdk, String abi) throws IOException {
        if (factory.getClass() == skipped) {
            return;
        }
        try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
            Memory memory = emulator.getMemory();
            memory.setLibraryResolver(new AndroidResolver(sdk));
            emulator.getSyscallHandler().setEnableThreadDispatcher(true);
            emulator.getSyscallHandler().addIOResolver((e, path, oflags) -> resolve(path, oflags));
            configure(emulator);
            Module module = memory.load(new File("src/test/native/android/libs/" + abi + "/lib" + library + ".so"));
            prepare(emulator, module);
            assertEquals(factory.getClass().getSimpleName() + ", sdk " + sdk + ", " + abi, expected, module.callFunction(emulator, function).intValue());
        }
    }
}
