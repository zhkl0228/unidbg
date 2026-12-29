package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.linux.thread.FutexLockWaiter;
import com.github.unidbg.linux.thread.FutexWaiter;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadContextSwitchException;
import com.github.unidbg.thread.Waiter;
import com.github.unidbg.unix.MappedMemory;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.struct.TimeSpec;
import com.github.unidbg.unix.syscall.Arguments;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Predicate;

/**
 * The operations of futex, by which threads wait for each other.
 */
final class Futexes {

    private static final Logger log = LoggerFactory.getLogger(Futexes.class);

    private static final int FUTEX_CMD_MASK = 0x7f;
    private static final int FUTEX_PRIVATE_FLAG = 0x80;
    private static final int FUTEX_CLOCK_REALTIME = 0x100;
    private static final int FUTEX_WAIT = 0;
    private static final int FUTEX_WAKE = 1;
    private static final int FUTEX_REQUEUE = 3;
    private static final int FUTEX_CMP_REQUEUE = 4;
    private static final int FUTEX_WAKE_OP = 5;
    private static final int FUTEX_LOCK_PI = 6;
    private static final int FUTEX_UNLOCK_PI = 7;
    private static final int FUTEX_TRYLOCK_PI = 8;
    private static final int FUTEX_WAIT_BITSET = 9;
    private static final int FUTEX_WAKE_BITSET = 10;
    private static final int FUTEX_LOCK_PI2 = 13;

    private static final int ALL_BITS = -1; // FUTEX_BITSET_MATCH_ANY

    /**
     * What the word of a lock has besides the id of its owner: whether the kernel has to be told when it is given back.
     */
    private static final int FUTEX_WAITERS = 0x80000000;
    private static final int FUTEX_TID_MASK = 0x3fffffff;

    private final AndroidSyscallHandler handler;

    Futexes(AndroidSyscallHandler handler) {
        this.handler = handler;
    }

    int call(Emulator<?> emulator) {
        Arguments arguments = new Arguments(emulator);
        Pointer uaddr = arguments.getPointer(0);
        int op = arguments.getInt(1);
        int val = arguments.getInt(2);
        int command = op & FUTEX_CMD_MASK;
        boolean isPrivate = (op & FUTEX_PRIVATE_FLAG) != 0;
        Object key = MappedMemory.getWord(emulator, UnidbgPointer.nativeValue(uaddr), !isPrivate);
        int old = uaddr.getInt(0);
        if (log.isDebugEnabled()) {
            log.debug("futex uaddr={}, op=0x{}, val=0x{}, old=0x{}, task={}, LR={}", uaddr, Integer.toHexString(op), Integer.toHexString(val), Integer.toHexString(old), (Task) emulator.get(Task.TASK_KEY), emulator.getContext().getLRPointer());
        }
        switch (command) {
            case FUTEX_WAIT:
                return wait(emulator, uaddr, key, val, ALL_BITS, getTime(emulator, arguments));
            case FUTEX_WAIT_BITSET:
                return arguments.getInt(5) == 0 ? -UnixEmulator.EINVAL : wait(emulator, uaddr, key, val, arguments.getInt(5), getTimeLeft(emulator, arguments, (op & FUTEX_CLOCK_REALTIME) != 0));
            case FUTEX_WAKE:
                return finish(emulator, wake(emulator, key, val, ALL_BITS));
            case FUTEX_WAKE_BITSET:
                return arguments.getInt(5) == 0 ? -UnixEmulator.EINVAL : finish(emulator, wake(emulator, key, val, arguments.getInt(5)));
            case FUTEX_CMP_REQUEUE:
                return old != arguments.getInt(5) ? -UnixEmulator.EAGAIN : finish(emulator, requeue(emulator, key, val, arguments, isPrivate));
            case FUTEX_REQUEUE:
                return finish(emulator, requeue(emulator, key, val, arguments, isPrivate));
            case FUTEX_WAKE_OP:
                return finish(emulator, wakeWithOperation(emulator, key, val, arguments, isPrivate));
            case FUTEX_LOCK_PI:
            case FUTEX_LOCK_PI2:
                return lock(emulator, uaddr, key, old, () -> getTimeLeft(emulator, arguments, command == FUTEX_LOCK_PI || (op & FUTEX_CLOCK_REALTIME) != 0));
            case FUTEX_TRYLOCK_PI:
                return tryLock(emulator, uaddr, old);
            case FUTEX_UNLOCK_PI:
                return unlock(emulator, uaddr, key, old);
            default:
                log.warn("futex fails with ENOSYS for an operation that is not implemented: uaddr={}, op=0x{}, val=0x{}, old=0x{}, LR={}", uaddr, Integer.toHexString(op), Integer.toHexString(val), Integer.toHexString(old), emulator.getContext().getLRPointer());
                return -UnixEmulator.ENOSYS;
        }
    }

    /**
     * @return in nanoseconds, null without a time
     */
    private static Long getTime(Emulator<?> emulator, Arguments arguments) {
        Pointer timeout = arguments.getOptionalPointer(3);
        return timeout == null ? null : TimeSpec.createTimeSpec(emulator, timeout).toNanos();
    }

    /**
     * For an operation that has the time to wait until.
     */
    private Long getTimeLeft(Emulator<?> emulator, Arguments arguments, boolean timeOfDay) {
        Long time = getTime(emulator, arguments);
        return time == null ? null : (Long) Math.max(time - handler.getWaitClock(emulator, timeOfDay), 0);
    }

    /**
     * @param nanos how long at most, null for as long as it takes
     */
    private int wait(Emulator<?> emulator, Pointer uaddr, Object key, int val, int bits, Long nanos) {
        if (uaddr.getInt(0) != val) {
            return -UnixEmulator.EAGAIN;
        }
        return AndroidSyscallHandler.waitFor(emulator, new FutexWaiter(uaddr, key, val, bits, nanos));
    }

    /**
     * Lets the threads run that the call woke.
     *
     * @param count what the call returns
     */
    private int finish(Emulator<?> emulator, int count) {
        if (count > 0 || emulator.getThreadDispatcher().getTaskCount() > 1) {
            throw new ThreadContextSwitchException().setReturnValue(count);
        }
        return 0;
    }

    /**
     * @return the threads of all processes
     */
    private static List<Task> getThreads(Emulator<?> emulator) {
        List<Task> threads = emulator.getThreadDispatcher().getTaskList();
        threads.addAll(emulator.getThreadDispatcher().getProcesses().getOtherTasks());
        return threads;
    }

    private static List<FutexWaiter> findWaiters(Emulator<?> emulator, Object key, int bits) {
        List<FutexWaiter> waiters = new ArrayList<>();
        for (Task task : getThreads(emulator)) {
            Waiter waiter = task.getWaiter();
            if (waiter instanceof FutexWaiter && ((FutexWaiter) waiter).isWaiting(key, bits)) {
                waiters.add((FutexWaiter) waiter);
            }
        }
        return waiters;
    }

    /**
     * @param limit how many at most, one also for less
     * @return how many threads it woke
     */
    private static int wake(Emulator<?> emulator, Object key, int limit, int bits) {
        int count = 0;
        for (FutexWaiter waiter : findWaiters(emulator, key, bits)) {
            waiter.wakeUp();
            if (++count >= limit) {
                break;
            }
        }
        return count;
    }

    /**
     * Wakes some of the threads, and has others wait at another place.
     *
     * @return how many both are
     */
    private static int requeue(Emulator<?> emulator, Object key, int wakeLimit, Arguments arguments, boolean isPrivate) {
        long moveLimit = arguments.getInt(3);
        Pointer other = arguments.getPointer(4);
        Object otherKey = MappedMemory.getWord(emulator, UnidbgPointer.nativeValue(other), !isPrivate);
        int count = 0;
        for (FutexWaiter waiter : findWaiters(emulator, key, ALL_BITS)) {
            if (count < wakeLimit) {
                waiter.wakeUp();
            } else if (count - Math.max(wakeLimit, 0) < moveLimit) {
                waiter.move(other, otherKey);
            } else {
                break;
            }
            count++;
        }
        return count;
    }

    private static final int FUTEX_OP_OPARG_SHIFT = 8;

    /**
     * Changes the word at another place, and wakes who waits there too when the old value was like the guest says.
     */
    private static int wakeWithOperation(Emulator<?> emulator, Object key, int limit, Arguments arguments, boolean isPrivate) {
        Pointer other = arguments.getPointer(4);
        int encoded = arguments.getInt(5);
        int operation = encoded >>> 28, comparison = encoded >>> 24 & 0xf;
        int operand = encoded << 8 >> 20, compared = encoded << 20 >> 20;
        if ((operation & FUTEX_OP_OPARG_SHIFT) != 0) {
            operand = 1 << operand;
        }
        int old = other.getInt(0);
        Integer changed = change(old, operation & ~FUTEX_OP_OPARG_SHIFT, operand);
        Boolean wakesOthers = compare(old, comparison, compared);
        if (changed == null || wakesOthers == null) {
            return -UnixEmulator.ENOSYS;
        }
        other.setInt(0, changed);
        int count = wake(emulator, key, limit, ALL_BITS);
        return wakesOthers ? count + wake(emulator, MappedMemory.getWord(emulator, UnidbgPointer.nativeValue(other), !isPrivate), arguments.getInt(3), ALL_BITS) : count;
    }

    /**
     * @return null for an operation that Linux does not have
     */
    private static Integer change(int old, int operation, int operand) {
        switch (operation) {
            case 0: // FUTEX_OP_SET
                return operand;
            case 1: // FUTEX_OP_ADD
                return old + operand;
            case 2: // FUTEX_OP_OR
                return old | operand;
            case 3: // FUTEX_OP_ANDN
                return old & ~operand;
            case 4: // FUTEX_OP_XOR
                return old ^ operand;
            default:
                return null;
        }
    }

    /**
     * @return null for a comparison that Linux does not have
     */
    private static Boolean compare(int old, int comparison, int compared) {
        switch (comparison) {
            case 0: // FUTEX_OP_CMP_EQ
                return old == compared;
            case 1: // FUTEX_OP_CMP_NE
                return old != compared;
            case 2: // FUTEX_OP_CMP_LT
                return old < compared;
            case 3: // FUTEX_OP_CMP_LE
                return old <= compared;
            case 4: // FUTEX_OP_CMP_GT
                return old > compared;
            case 5: // FUTEX_OP_CMP_GE
                return old >= compared;
            default:
                return null;
        }
    }

    private interface TimeLimit {
        Long get();
    }

    private static int lock(Emulator<?> emulator, Pointer uaddr, Object key, int old, TimeLimit limit) {
        int result = tryLock(emulator, uaddr, old);
        if (result != -UnixEmulator.EAGAIN) {
            return result;
        }
        int owner = old & FUTEX_TID_MASK;
        if (getThreads(emulator).stream().noneMatch(task -> !task.isFinish() && task.getId() == owner)) {
            return -UnixEmulator.ESRCH;
        }
        uaddr.setInt(0, old | FUTEX_WAITERS);
        return AndroidSyscallHandler.waitFor(emulator, new FutexLockWaiter(key, limit.get()));
    }

    /**
     * @return EAGAIN when another thread has the lock
     */
    private static int tryLock(Emulator<?> emulator, Pointer uaddr, int old) {
        int thread = AndroidSyscallHandler.getCurrentThreadId(emulator);
        int owner = old & FUTEX_TID_MASK;
        if (owner != 0) {
            return owner == thread ? -UnixEmulator.EDEADLK : -UnixEmulator.EAGAIN;
        }
        uaddr.setInt(0, old | thread);
        return 0;
    }

    /**
     * Hands the lock over to the first thread that waits for it.
     */
    private int unlock(Emulator<?> emulator, Pointer uaddr, Object key, int old) {
        if ((old & FUTEX_TID_MASK) != AndroidSyscallHandler.getCurrentThreadId(emulator)) {
            return -UnixEmulator.EPERM;
        }
        Predicate<Task> waits = task -> task.getWaiter() instanceof FutexLockWaiter && ((FutexLockWaiter) task.getWaiter()).isWaiting(key);
        Task next = null;
        int count = 0;
        for (Task task : getThreads(emulator)) {
            if (waits.test(task)) {
                next = next == null ? task : next;
                count++;
            }
        }
        if (next == null) {
            uaddr.setInt(0, 0);
            return 0;
        }
        uaddr.setInt(0, count > 1 ? next.getId() | FUTEX_WAITERS : next.getId());
        ((FutexLockWaiter) next.getWaiter()).setOwner();
        throw new ThreadContextSwitchException().setReturnValue(0);
    }

}
