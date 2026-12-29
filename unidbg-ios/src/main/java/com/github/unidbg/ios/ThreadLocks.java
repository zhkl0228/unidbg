package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.ios.thread.SequenceWaiter;
import com.github.unidbg.unix.UnixEmulator;
import unicorn.Arm64Const;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * What the kernel knows of the mutexes, condition variables and read-write locks of libsystem_pthread, and of the words that
 * threads wait for with __ulock_wait: who waits, and what was given away before the one it is for has come to wait. The state
 * of a lock is in its own words, which count the requests (L), those that are done (U) and how far the kernel is (S), with
 * some bits below the count. libsystem_pthread only calls the kernel when threads want a lock at a time. Those of a process may
 * share a lock with those of another one, see {@link com.github.unidbg.unix.MappedMemory#getWord}.
 */
final class ThreadLocks {

    private static final int INC = 0x100; // of a count
    private static final int COUNT = -INC;

    private static final int L_KERNEL = 0x1; // no thread takes the lock without the kernel
    private static final int L_EXCLUSIVE = 0x2;
    private static final int L_WRITER = 0x4; // one waits
    private static final int L_OVERLAP = 0x40; // the thread reads along with those that already do
    private static final int L_INIT = 0x80; // nobody has been in the kernel for the lock since it was free
    private static final int S_WRITER = 0x4;

    private static final int POLICY = 0x1c0; // of the options of a mutex
    private static final int POLICY_FIRST_FIT = 0x80;

    private static int compare(int sequence, int other) { // it wraps
        return sequence - other;
    }

    private static int latest(int sequence, int other) {
        return compare(sequence, other) > 0 ? sequence : other;
    }

    private static int count(int from, int to) {
        return ((to & COUNT) - (from & COUNT)) / INC;
    }

    private static SequenceWaiter lowest(List<SequenceWaiter> waiters) {
        return waiters.stream().min(Comparator.comparing(SequenceWaiter::getSequence, ThreadLocks::compare)).orElse(null);
    }

    private static SequenceWaiter granted(int sequence, int threadPort, int result) {
        SequenceWaiter waiter = new SequenceWaiter(sequence, threadPort);
        waiter.grant(result);
        return waiter;
    }

    private static class Mutex {
        final List<SequenceWaiter> waiters = new ArrayList<>(); // as they came
        final Set<Integer> given = new HashSet<>(); // the turns of threads that have not come yet
    }

    private final Map<Object, Mutex> mutexes = new HashMap<>();

    /**
     * With the first fit policy the thread that comes first has the turn, and tries to take the mutex then.
     */
    private static int turnOf(int sequence, int flags) {
        return (flags & POLICY) == POLICY_FIRST_FIT ? 0 : sequence & COUNT;
    }

    SequenceWaiter waitForMutex(Object mutex, int mgen, int flags, int threadPort) {
        Mutex queue = mutexes.computeIfAbsent(mutex, key -> new Mutex());
        SequenceWaiter waiter = new SequenceWaiter(turnOf(mgen, flags), threadPort);
        if (queue.given.remove(waiter.getSequence())) {
            waiter.grant(0);
            removeIfUnused(mutex, queue);
        } else {
            queue.waiters.add(waiter);
            waiter.setLimit(0, () -> {
                queue.waiters.remove(waiter);
                removeIfUnused(mutex, queue);
            });
        }
        return waiter;
    }

    void dropMutex(Object mutex, int ugen, int flags) {
        Mutex queue = mutexes.computeIfAbsent(mutex, key -> new Mutex());
        int turn = turnOf((ugen & COUNT) + INC, flags);
        for (SequenceWaiter waiter : queue.waiters) {
            if (waiter.getSequence() == turn) {
                queue.waiters.remove(waiter);
                waiter.grant(0);
                removeIfUnused(mutex, queue);
                return;
            }
        }
        queue.given.add(turn);
    }

    private void removeIfUnused(Object mutex, Mutex queue) {
        if (queue.waiters.isEmpty() && queue.given.isEmpty()) {
            mutexes.remove(mutex);
        }
    }

    private static class Condition {
        final List<SequenceWaiter> waiters = new ArrayList<>();
        final List<Integer> signals = new ArrayList<>(); // each for one of those up to a request that have not come yet
        Integer broadcast; // for all of them

        int requests; // L and S, but S as it is once the threads have counted that they go on
        int done;
    }

    private final Map<Object, Condition> conditions = new HashMap<>();

    private Condition getCondition(Object cond, int cgen, int csgen) {
        Condition condition = conditions.get(cond);
        if (condition == null) {
            condition = new Condition();
            condition.requests = cgen & COUNT;
            condition.done = csgen & COUNT;
            conditions.put(cond, condition);
        } else {
            condition.requests = latest(cgen & COUNT, condition.requests);
            condition.done = latest(csgen & COUNT, condition.done);
        }
        return condition;
    }

    /**
     * Counts requests that are done. Once all are, no signal is left for a thread that has not come yet.
     */
    private void finish(Object cond, Condition condition, int requests) {
        condition.done += requests * INC;
        if (condition.done == condition.requests) {
            conditions.remove(cond);
        }
    }

    /**
     * @param nanos 0 to wait without a limit
     */
    SequenceWaiter waitForCondition(Object cond, int cgen, int csgen, int threadPort, long nanos) {
        Condition condition = getCondition(cond, cgen, csgen);
        int sequence = cgen & COUNT;
        Integer signal = condition.signals.stream().filter(upTo -> compare(sequence, upTo) <= 0).min(ThreadLocks::compare).orElse(null);
        if (signal != null || condition.broadcast != null && compare(sequence, condition.broadcast) <= 0) {
            condition.signals.remove(signal);
            finish(cond, condition, 1);
            return granted(sequence, threadPort, INC);
        }
        SequenceWaiter waiter = new SequenceWaiter(sequence, threadPort);
        waiter.setLimit(nanos, () -> {
            condition.waiters.remove(waiter);
            finish(cond, condition, 1);
        });
        condition.waiters.add(waiter);
        return waiter;
    }

    /**
     * @param threadPort of the thread to wake, 0 for any
     */
    void signalCondition(Object cond, int cgen, int csgen, int threadPort) {
        Condition condition = getCondition(cond, cgen, csgen);
        int upTo = cgen & COUNT;
        SequenceWaiter waiter;
        if (threadPort == 0) {
            waiter = lowest(condition.waiters);
        } else {
            waiter = condition.waiters.stream().filter(w -> w.getThreadPort() == threadPort).findFirst().orElse(null);
        }
        if (waiter != null && compare(waiter.getSequence(), upTo) <= 0) {
            condition.waiters.remove(waiter);
            waiter.grant(INC);
            finish(cond, condition, 1);
        } else if (threadPort == 0) {
            condition.signals.add(upTo);
        } else { // the thread is on its way, and which request it has is not known
            broadcastCondition(cond, cgen, csgen);
        }
    }

    void broadcastCondition(Object cond, int cgen, int csgen) {
        Condition condition = getCondition(cond, cgen, csgen);
        int upTo = cgen & COUNT;
        List<SequenceWaiter> waiters = new ArrayList<>(condition.waiters);
        waiters.removeIf(waiter -> compare(waiter.getSequence(), upTo) > 0);
        waiters.forEach(waiter -> waiter.grant(INC));
        condition.waiters.removeAll(waiters);
        condition.signals.clear();
        condition.broadcast = upTo;
        finish(cond, condition, waiters.size());
    }

    private static class ReadWriteLock {
        final List<SequenceWaiter> readers = new ArrayList<>();
        final List<SequenceWaiter> writers = new ArrayList<>();

        boolean unlocked; // but not all have come that want the lock
        int unlockedUpTo, unlockedWord, missing;

        boolean overlap; // only threads that read have the lock, and none waits to write
        int next; // S once all have it that were given the lock
    }

    private final Map<Object, ReadWriteLock> readWriteLocks = new HashMap<>();

    SequenceWaiter waitForReadWriteLock(Object rwlock, boolean write, int lgen, int sgen, int threadPort) {
        ReadWriteLock lock = readWriteLocks.computeIfAbsent(rwlock, key -> new ReadWriteLock());
        int sequence = lgen & COUNT;
        if (!write && lock.overlap && (lgen & (L_WRITER | L_EXCLUSIVE | L_INIT)) == 0 && (sgen & S_WRITER) == 0 && compare(sgen & COUNT, lock.next) <= 0) {
            lock.next += INC;
            return granted(sequence, threadPort, INC | L_OVERLAP);
        }
        SequenceWaiter waiter = new SequenceWaiter(sequence, threadPort);
        List<SequenceWaiter> waiters = write ? lock.writers : lock.readers;
        waiters.add(waiter);
        waiter.setLimit(0, () -> waiters.remove(waiter));
        if (lock.unlocked && compare(sequence, lock.unlockedUpTo) <= 0 && --lock.missing == 0) {
            lock.unlocked = false;
            giveAway(lock, lock.unlockedWord);
        }
        return waiter;
    }

    void unlockReadWriteLock(Object rwlock, int lgen, int ugen, int sgen) {
        ReadWriteLock lock = readWriteLocks.computeIfAbsent(rwlock, key -> new ReadWriteLock());
        int word = sgen & COUNT;
        if (lock.overlap && compare(word, lock.next) < 0) {
            return; // that is the turn of one that reads along, but has not counted itself yet
        }
        lock.overlap = false;
        int upTo = lgen & COUNT;
        int come = (int) lock.readers.stream().filter(waiter -> compare(waiter.getSequence(), upTo) <= 0).count()
                + (int) lock.writers.stream().filter(waiter -> compare(waiter.getSequence(), upTo) <= 0).count();
        int missing = count(ugen, lgen) - come;
        if (missing > 0) {
            lock.unlocked = true;
            lock.unlockedUpTo = upTo;
            lock.unlockedWord = word;
            lock.missing = missing;
        } else {
            giveAway(lock, word);
        }
    }

    /**
     * Gives the lock to the next one, or to all that read up to the next one that writes.
     */
    private static void giveAway(ReadWriteLock lock, int word) {
        SequenceWaiter writer = lowest(lock.writers);
        List<SequenceWaiter> readers = new ArrayList<>(lock.readers);
        if (writer != null) {
            readers.removeIf(waiter -> compare(waiter.getSequence(), writer.getSequence()) > 0);
        }
        if (readers.isEmpty()) {
            lock.writers.remove(writer);
            Objects.requireNonNull(writer).grant(INC | L_KERNEL | L_EXCLUSIVE | (lock.writers.isEmpty() ? 0 : L_WRITER));
            return;
        }
        lock.readers.removeAll(readers);
        int granted = readers.size() * INC;
        readers.forEach(waiter -> waiter.grant(granted | (writer == null ? 0 : L_WRITER | L_KERNEL)));
        lock.overlap = writer == null;
        lock.next = word + granted;
    }

    private final Map<Object, List<SequenceWaiter>> words = new HashMap<>(); // those of __ulock_wait, with the operation as sequence

    /**
     * @param waited    how the thread waits, which one that wakes it has to know
     * @param operation the same with the flags
     * @param nanos     0 to wait without a limit
     */
    SequenceWaiter waitForWord(Object address, int waited, int operation, int threadPort, long nanos) {
        List<SequenceWaiter> waiters = words.computeIfAbsent(address, key -> new ArrayList<>());
        SequenceWaiter waiter = new SequenceWaiter(waited, threadPort) {
            @Override
            public void onContinueRun(Emulator<?> emulator) {
                returnWordResult(emulator, operation, getResult());
            }
        };
        waiter.setLimit(nanos, () -> {
            waiters.remove(waiter);
            removeWord(address, waiters);
        });
        waiters.add(waiter);
        return waiter;
    }

    /**
     * @return 0, or the negative errno when no thread waits, or waits with another operation
     */
    int wakeForWord(Object address, int operation, boolean all) {
        List<SequenceWaiter> waiters = words.get(address);
        if (waiters == null) {
            return -UnixEmulator.ENOENT;
        }
        if (waiters.get(0).getSequence() != operation) {
            return -UnixEmulator.EDOM;
        }
        do {
            SequenceWaiter waiter = waiters.remove(0);
            waiter.grant(waiters.size()); // that is how many still wait
        } while (all && !waiters.isEmpty());
        removeWord(address, waiters);
        return 0;
    }

    static final int ULF_NO_ERRNO = 0x1000000;

    /**
     * Returns from __ulock_wait or __ulock_wake: with this flag an error is a negative result, and errno stays as it is.
     */
    static void returnWordResult(Emulator<?> emulator, int operation, int result) {
        if (result < 0 && (operation & ULF_NO_ERRNO) != 0) {
            emulator.getBackend().reg_write(Arm64Const.UC_ARM64_REG_X0, -DarwinErrno.fromLinux(-result));
        } else {
            ((DarwinSyscallHandler) emulator.getSyscallHandler()).returnResult(emulator, result);
        }
    }

    private void removeWord(Object address, List<SequenceWaiter> waiters) {
        if (waiters.isEmpty()) {
            words.remove(address);
        }
    }

}
