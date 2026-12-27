package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import org.junit.Test;

import java.io.IOException;

/**
 * Without the thread dispatcher, which is off unless somebody turns it on, no thread runs that the program makes. What only
 * one of those could do does not happen, which a call that waits for no longer than some time tells.
 */
public class WithoutThreadsTest extends NativeLibraryTest {

    public WithoutThreadsTest() {
        super("without_threads");
    }

    @Override
    protected void configure(AndroidEmulator emulator) {
        emulator.getSyscallHandler().setEnableThreadDispatcher(false);
    }

    @Test
    public void timeouts() throws IOException {
        check(11111, "timeouts");
    }

    @Test
    public void createdThread() throws IOException {
        check(111, "created_thread");
    }

}
