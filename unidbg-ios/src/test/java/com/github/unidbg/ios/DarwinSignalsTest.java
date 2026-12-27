package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * Signals, their masks and the calls that wait for them
 */
public class DarwinSignalsTest extends AbstractNativeTest {

    public DarwinSignalsTest() {
        super("libsignals.dylib");
    }

    @Test
    public void masks() throws IOException {
        check("blocked_signals", "ignored_signals", "handler_masks");
    }

    @Test
    public void threads() throws IOException {
        check("threads_of_signals", "workers_take_no_signals");
    }

    @Test
    public void waits() throws IOException {
        check("waits_for_signals", "suspends");
    }

    @Test
    public void select() throws IOException {
        check("masked_selects");
    }

    @Test
    public void abort() throws IOException {
        check("handled_abort");
    }

    @Test
    public void withoutThreads() throws IOException {
        threads = false;
        check("blocked_signals", "ignored_signals", "handler_masks");
    }

}
