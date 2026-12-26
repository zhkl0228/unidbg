package com.github.unidbg.ios;

import org.junit.Test;

import java.io.IOException;

/**
 * Mutexes, condition variables and read-write locks of threads that take turns. The functions are in
 * src/test/native/pthread_locks.c.
 */
public class PthreadLocksTest extends AbstractNativeTest {

    public PthreadLocksTest() {
        super("libpthread_locks.dylib");
    }

    @Test
    public void mutex() throws IOException {
        check("mutex_results", "mutex_excludes", "mutex_excludes_recursive", "mutex_excludes_first_fit", "mutex_waits", "mutex_signal");
    }

    @Test
    public void conditionVariable() throws IOException {
        check("cond_times_out", "cond_wakes", "cond_signals_thread", "cond_passes_turns", "cond_queue");
    }

    @Test
    public void readWriteLock() throws IOException {
        check("rwlock_results", "rwlock_excludes");
    }

}
