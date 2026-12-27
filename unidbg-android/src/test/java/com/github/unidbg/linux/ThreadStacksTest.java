package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.memory.Memory;
import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertEquals;

/**
 * Threads run on the stacks that the C library gives them, however many there are.
 */
public class ThreadStacksTest extends NativeLibraryTest {

    public ThreadStacksTest() {
        super("thread_stacks");
    }

    @Test
    public void ownStack() throws IOException {
        check(1111111, "own_stack");
    }

    @Test
    public void many() throws IOException {
        check(60, "many");
    }

    @Test
    public void detached() throws IOException {
        check(60, "detached");
    }

    @Test
    public void oneAfterAnother() throws IOException {
        check(300, "one_after_another");
    }

    @Test
    public void cloned() throws IOException {
        check(11, "cloned");
        check(11, "raw_cloned");
    }

    /** Also when no thread is left. */
    @Test
    public void runThreads() throws IOException {
        try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().build()) {
            Memory memory = emulator.getMemory();
            memory.setLibraryResolver(new AndroidResolver(23));
            emulator.getSyscallHandler().setEnableThreadDispatcher(true);
            Module module = memory.load(new File("src/test/native/android/libs/arm64-v8a/libthread_stacks.so"));
            assertEquals(60, module.callFunction(emulator, "detached").intValue());
            for (int i = 0; i < 3; i++) {
                emulator.getThreadDispatcher().runThreads(100, TimeUnit.MILLISECONDS);
            }
            assertEquals(0, emulator.getThreadDispatcher().getTaskCount());
        }
    }

}
