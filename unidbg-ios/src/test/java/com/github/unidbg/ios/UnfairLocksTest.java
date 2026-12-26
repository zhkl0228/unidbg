package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * os_unfair_lock, which iOS 7.1 does not have yet. The functions are in src/test/native/unfair_locks.c.
 */
public class UnfairLocksTest extends AbstractNativeTest {

    public UnfairLocksTest() {
        super("libunfair_locks.dylib");
    }

    @Test
    public void lock() throws IOException {
        check("unfair_lock_try", "unfair_lock_excludes", "unfair_lock_waits", "unfair_lock_signal");
    }

    @Test
    public void recursiveLock() throws IOException {
        check("recursive_lock_counts");
    }

}
