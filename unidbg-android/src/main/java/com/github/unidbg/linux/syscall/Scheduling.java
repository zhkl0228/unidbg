package com.github.unidbg.linux.syscall;

import com.github.unidbg.Emulator;
import com.github.unidbg.thread.Task;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.struct.TimeSpec;
import com.github.unidbg.unix.syscall.Arguments;
import com.github.unidbg.unix.syscall.Syscall;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HashMap;
import java.util.Map;
import java.util.function.BiPredicate;

/**
 * The policy and the priority of each thread, which make no difference: the threads run one after the other.
 */
public final class Scheduling {

    private static final Logger log = LoggerFactory.getLogger(Scheduling.class);

    private static final int SCHED_OTHER = 0;
    private static final int SCHED_FIFO = 1;
    private static final int SCHED_RR = 2;
    private static final int SCHED_BATCH = 3;
    private static final int SCHED_IDLE = 5;
    private static final int SCHED_DEADLINE = 6;
    private static final int SCHED_RESET_ON_FORK = 0x40000000;

    private static final int MAX_REAL_TIME_PRIORITY = 99;

    private static final int PRIO_PROCESS = 0;
    private static final int PRIO_USER = 2;
    private static final int MIN_NICE = -20;
    private static final int MAX_NICE = 19;

    /**
     * How long a thread runs before another one of the same priority does.
     */
    private static final long INTERVAL_NANOS = 4000000;

    private static final class Schedule {
        private int policy = SCHED_OTHER;
        private int priority;
        private int nice;
        private int diskPriority; // the class in the bits from 13 on, and the level
    }

    private final Map<Integer, Schedule> schedules = new HashMap<>(); // by the ids of the threads
    private final BiPredicate<Emulator<?>, Integer> threads;

    private final Credentials credentials;

    /**
     * @param threads whether there is a thread with an id
     */
    public Scheduling(BiPredicate<Emulator<?>, Integer> threads, Credentials credentials) {
        this.threads = threads;
        this.credentials = credentials;
    }

    public void addTo(Map<String, Syscall> calls) {
        calls.put("sched_get_priority_max", (emulator, arguments) -> getPriorityLimit(arguments.getInt(0), MAX_REAL_TIME_PRIORITY));
        calls.put("sched_get_priority_min", (emulator, arguments) -> getPriorityLimit(arguments.getInt(0), 1));
        calls.put("sched_setparam", this::setParameter);
        calls.put("sched_rr_get_interval", this::getInterval);
        calls.put("sched_getattr", this::getAttributes);
        calls.put("sched_setattr", this::setAttributes);
        calls.put("ioprio_get", this::getDiskPriority);
        calls.put("ioprio_set", this::setDiskPriority);
    }

    /**
     * @return null without such a thread
     */
    private Schedule get(Emulator<?> emulator, int id) {
        int thread = id == 0 ? emulator.<Task>get(Task.TASK_KEY).getId() : id;
        return threads.test(emulator, thread) ? schedules.computeIfAbsent(thread, key -> new Schedule()) : null;
    }

    /**
     * A thread has at first what the one that makes it has.
     */
    public void inherit(Emulator<?> emulator, int id) {
        Schedule creator = get(emulator, 0);
        Schedule schedule = new Schedule();
        boolean reset = (creator.policy & SCHED_RESET_ON_FORK) != 0;
        schedule.policy = reset ? SCHED_OTHER : creator.policy;
        schedule.priority = reset ? 0 : creator.priority;
        schedule.nice = reset && creator.nice < 0 ? 0 : creator.nice;
        schedule.diskPriority = creator.diskPriority;
        schedules.put(id, schedule);
    }

    private static final int IOPRIO_WHO_PROCESS = 1;
    private static final int IOPRIO_WHO_USER = 3;
    private static final int IOPRIO_CLASS_SHIFT = 13;
    private static final int IOPRIO_CLASS_NONE = 0;
    private static final int IOPRIO_CLASS_IDLE = 3;
    private static final int IOPRIO_LEVELS = 8;

    /**
     * @param which IOPRIO_WHO_PROCESS for a thread, the others are for groups that this process alone is in
     */
    private Schedule getForDisk(Emulator<?> emulator, int which, int id) {
        return get(emulator, which == IOPRIO_WHO_PROCESS ? id : 0);
    }

    private int getDiskPriority(Emulator<?> emulator, Arguments arguments) {
        int which = arguments.getInt(0);
        if (which < IOPRIO_WHO_PROCESS || which > IOPRIO_WHO_USER) {
            return -UnixEmulator.EINVAL;
        }
        Schedule schedule = getForDisk(emulator, which, arguments.getInt(1));
        return schedule == null ? -UnixEmulator.ESRCH : schedule.diskPriority;
    }

    private int setDiskPriority(Emulator<?> emulator, Arguments arguments) {
        int which = arguments.getInt(0);
        int priority = arguments.getInt(2);
        int kind = priority >>> IOPRIO_CLASS_SHIFT;
        int level = priority & (1 << IOPRIO_CLASS_SHIFT) - 1;
        if (kind > IOPRIO_CLASS_IDLE || (kind == IOPRIO_CLASS_NONE ? level != 0 : level >= IOPRIO_LEVELS) || which < IOPRIO_WHO_PROCESS || which > IOPRIO_WHO_USER) {
            return -UnixEmulator.EINVAL;
        }
        Schedule schedule = getForDisk(emulator, which, arguments.getInt(1));
        if (schedule == null) {
            return -UnixEmulator.ESRCH;
        }
        schedule.diskPriority = priority;
        return 0;
    }

    private static boolean isRealTime(int policy) {
        int kind = policy & ~SCHED_RESET_ON_FORK;
        return kind == SCHED_FIFO || kind == SCHED_RR;
    }

    private static boolean isPolicy(int policy) {
        int kind = policy & ~SCHED_RESET_ON_FORK;
        return isRealTime(kind) || kind == SCHED_OTHER || kind == SCHED_BATCH || kind == SCHED_IDLE;
    }

    private static int getPriorityLimit(int policy, int realTime) {
        if (isRealTime(policy)) {
            return realTime;
        }
        return isPolicy(policy) || policy == SCHED_DEADLINE ? 0 : -UnixEmulator.EINVAL;
    }

    public int setScheduler(Emulator<?> emulator, int id, int policy, Pointer parameter) {
        return setSchedule(get(emulator, id), policy, parameter.getInt(0));
    }

    private int setParameter(Emulator<?> emulator, Arguments arguments) {
        Schedule schedule = get(emulator, arguments.getInt(0));
        return schedule == null ? -UnixEmulator.ESRCH : setSchedule(schedule, schedule.policy, arguments.getPointer(1).getInt(0));
    }

    /**
     * For a thread to run before all others takes root: RLIMIT_RTPRIO is 0.
     */
    private int setSchedule(Schedule schedule, int policy, int priority) {
        if (schedule == null) {
            return -UnixEmulator.ESRCH;
        }
        boolean valid = isRealTime(policy) ? priority >= 1 && priority <= MAX_REAL_TIME_PRIORITY : priority == 0;
        if (!valid || !isPolicy(policy)) {
            return -UnixEmulator.EINVAL;
        }
        if (isRealTime(policy) && !credentials.isRoot() && (policy != schedule.policy || priority > schedule.priority)) {
            return -UnixEmulator.EPERM;
        }
        schedule.policy = policy;
        schedule.priority = priority;
        return 0;
    }

    public int getScheduler(Emulator<?> emulator, int id) {
        Schedule schedule = get(emulator, id);
        return schedule == null ? -UnixEmulator.ESRCH : schedule.policy;
    }

    public int getParameter(Emulator<?> emulator, int id, Pointer parameter) {
        Schedule schedule = get(emulator, id);
        if (schedule == null) {
            return -UnixEmulator.ESRCH;
        }
        parameter.setInt(0, schedule.priority);
        return 0;
    }

    private static final int ATTRIBUTES_SIZE = 48; // of a struct sched_attr of the first version
    private static final int SCHED_FLAG_RESET_ON_FORK = 1;

    private int getAttributes(Emulator<?> emulator, Arguments arguments) {
        int id = arguments.getInt(0);
        Pointer attributes = arguments.getPointer(1);
        int size = arguments.getInt(2);
        if (size < ATTRIBUTES_SIZE || size > emulator.getPageSize() || arguments.getInt(3) != 0) {
            return -UnixEmulator.EINVAL;
        }
        Schedule schedule = get(emulator, id);
        if (schedule == null) {
            return -UnixEmulator.ESRCH;
        }
        boolean realTime = isRealTime(schedule.policy);
        ByteBuffer buffer = ByteBuffer.allocate(ATTRIBUTES_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(ATTRIBUTES_SIZE).putInt(schedule.policy & ~SCHED_RESET_ON_FORK);
        buffer.putLong((schedule.policy & SCHED_RESET_ON_FORK) == 0 ? 0 : SCHED_FLAG_RESET_ON_FORK);
        buffer.putInt(realTime ? 0 : schedule.nice).putInt(realTime ? schedule.priority : 0);
        attributes.write(0, buffer.array(), 0, ATTRIBUTES_SIZE);
        return 0;
    }

    private int setAttributes(Emulator<?> emulator, Arguments arguments) {
        int id = arguments.getInt(0);
        Pointer attributes = arguments.getPointer(1);
        int size = attributes.getInt(0);
        if (size != 0 && size < ATTRIBUTES_SIZE) {
            attributes.setInt(0, ATTRIBUTES_SIZE);
            return -UnixEmulator.E2BIG;
        }
        int policy = attributes.getInt(4);
        long flags = attributes.getLong(8);
        if (policy < 0 || arguments.getInt(2) != 0) {
            return -UnixEmulator.EINVAL;
        }
        if (policy == SCHED_DEADLINE || (flags & ~SCHED_FLAG_RESET_ON_FORK) != 0) {
            log.warn("sched_setattr fails with EINVAL for what is not implemented: policy={}, flags=0x{}", policy, Long.toHexString(flags));
            return -UnixEmulator.EINVAL;
        }
        Schedule schedule = get(emulator, id);
        int ret = setSchedule(schedule, flags == 0 ? policy : policy | SCHED_RESET_ON_FORK, attributes.getInt(20));
        if (ret == 0 && !isRealTime(policy)) {
            schedule.nice = Math.max(MIN_NICE, Math.min(attributes.getInt(16), MAX_NICE));
        }
        return ret;
    }

    private int getInterval(Emulator<?> emulator, Arguments arguments) {
        Schedule schedule = get(emulator, arguments.getInt(0));
        if (schedule == null) {
            return -UnixEmulator.ESRCH;
        }
        TimeSpec interval = TimeSpec.createTimeSpec(emulator, arguments.getPointer(1));
        interval.setNanos((schedule.policy & ~SCHED_RESET_ON_FORK) == SCHED_FIFO ? 0 : INTERVAL_NANOS);
        interval.pack();
        return 0;
    }

    /**
     * @return 20 less the nice value, as the kernel gives it for it not to be negative
     */
    public int getPriority(Emulator<?> emulator, int which, int id) {
        if (which < PRIO_PROCESS || which > PRIO_USER) {
            return -UnixEmulator.EINVAL;
        }
        Schedule schedule = get(emulator, which == PRIO_PROCESS ? id : 0);
        return schedule == null ? -UnixEmulator.ESRCH : 20 - schedule.nice;
    }

    public int setPriority(Emulator<?> emulator, int which, int id, int nice) {
        if (which < PRIO_PROCESS || which > PRIO_USER) {
            return -UnixEmulator.EINVAL;
        }
        Schedule schedule = get(emulator, which == PRIO_PROCESS ? id : 0);
        if (schedule == null) {
            return -UnixEmulator.ESRCH;
        }
        schedule.nice = Math.max(MIN_NICE, Math.min(nice, MAX_NICE));
        return 0;
    }

}
