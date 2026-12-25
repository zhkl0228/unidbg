package com.github.unidbg.thread;

import com.github.unidbg.arm.backend.Backend;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

/**
 * Interrupts the code of a guest that has run for as long as it may: code that spins makes no system call to leave at. One
 * thread looks after all emulators, from the first run with a limit until there has been none for a while.
 */
final class RunLimiter {

    static final long UNLIMITED = Long.MAX_VALUE;

    private static final long MIN_TICK_NANOS = TimeUnit.MILLISECONDS.toNanos(1);
    private static final long MAX_TICK_NANOS = TimeUnit.MILLISECONDS.toNanos(10);
    private static final long IDLE_NANOS = TimeUnit.SECONDS.toNanos(1);

    /**
     * Those the thread looks after, which guards itself and the thread. Locked before a limiter, never after.
     */
    private static final Set<RunLimiter> WATCHED = new HashSet<>();
    private static Thread watcher;

    private final Backend backend;
    private final BooleanSupplier debugging;

    private boolean watched;
    private boolean running;
    private long limitNanos = UNLIMITED;
    private long lastLimitNanos; // what the next one is taken to be while it is unlimited
    private long deadline; // of System.nanoTime(), the last one while it is unlimited

    /**
     * @param debugging whether a debugger waits for its user, which does not count as the code running
     */
    RunLimiter(Backend backend, BooleanSupplier debugging) {
        this.backend = backend;
        this.debugging = debugging;
    }

    /**
     * The code runs from now on, as long as it may.
     */
    void begin(long limitNanos) {
        synchronized (this) {
            running = true;
        }
        limit(limitNanos);
    }

    /**
     * The code does not run any more: nothing is interrupted once this returns.
     */
    synchronized void end() {
        running = false;
        limitNanos = UNLIMITED;
    }

    /**
     * Limits how long the code that runs may go on from now, not beyond the limit it has.
     */
    void limit(long limitNanos) {
        synchronized (this) {
            if (!running) {
                return;
            }
            long deadline = System.nanoTime() + limitNanos;
            if (limitNanos != UNLIMITED && (this.limitNanos == UNLIMITED || deadline - this.deadline < 0)) {
                this.deadline = deadline;
            }
            this.limitNanos = limitNanos;
            if (limitNanos == UNLIMITED) {
                return;
            }
            lastLimitNanos = limitNanos;
            if (watched) {
                return;
            }
            watched = true;
        }
        synchronized (WATCHED) {
            WATCHED.add(this);
            if (watcher == null) {
                watcher = new Thread(RunLimiter::watch, "unidbg run limiter");
                watcher.setDaemon(true);
                watcher.start();
            }
        }
    }

    private static void watch() {
        long tick = MIN_TICK_NANOS;
        while (true) {
            try {
                TimeUnit.NANOSECONDS.sleep(tick);
            } catch (InterruptedException e) {
                throw new IllegalStateException("Interrupted while watching the runs", e);
            }
            List<RunLimiter> limiters;
            synchronized (WATCHED) {
                WATCHED.removeIf(RunLimiter::isIdle);
                if (WATCHED.isEmpty()) {
                    watcher = null;
                    return;
                }
                limiters = new ArrayList<>(WATCHED);
            }
            tick = MAX_TICK_NANOS;
            for (RunLimiter limiter : limiters) {
                tick = Math.min(tick, limiter.check());
            }
            tick = Math.max(tick, MIN_TICK_NANOS);
        }
    }

    /**
     * @return whether there has been no limit for a while, for the thread to look after it no longer
     */
    private synchronized boolean isIdle() {
        if (limitNanos == UNLIMITED && System.nanoTime() - deadline >= IDLE_NANOS) {
            watched = false;
            return true;
        }
        return false;
    }

    /**
     * Interrupts the code when its time is up, again each time until it leaves: a request can come too early for a run
     * that is about to start.
     *
     * @return how long until the next check
     */
    private synchronized long check() {
        if (limitNanos == UNLIMITED) {
            return lastLimitNanos;
        }
        long now = System.nanoTime();
        if (debugging.getAsBoolean()) {
            deadline = now + limitNanos;
        }
        long left = deadline - now;
        if (left <= 0) {
            backend.emu_interrupt();
        }
        return left;
    }

}
