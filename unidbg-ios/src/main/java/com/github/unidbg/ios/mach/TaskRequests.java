package com.github.unidbg.ios.mach;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.AbstractLoader;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadDispatcher;
import com.github.unidbg.unix.DebugRegisters;
import com.github.unidbg.unix.HardwareBreakpoints;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;

/**
 * The calls of task.defs, thread_act.defs and mach_host.defs that tell of the threads of the process, and of the memory and the
 * time that the process, a thread or the whole system takes. A crash reporter also stops the threads with them, to read where
 * each of them is.
 */
public final class TaskRequests implements Mach {

    private static final Logger log = LoggerFactory.getLogger(TaskRequests.class);

    /**
     * What there is to know of the process and of the device.
     */
    public interface Source {

        /**
         * @param tid 0 for the main thread
         */
        ThreadPort getThreadPort(int tid);

        int[] getAuditToken();

        /**
         * @return where libdispatch has the queue that a thread runs a block of, in the data of the thread
         */
        long getDispatchQueueOffset();

        /**
         * @return the struct dyld_all_image_infos
         */
        UnidbgPointer getImageInfos();

        int getImageInfosSize();

        int getProcessors();

        /**
         * @return in bytes, what the system has of it
         */
        long getMemorySize();

        int getProcessorType();

        int getProcessorSubtype();

        /**
         * @return how many tasks were ready to run in the last 1, 5 and 15 minutes, by 1000
         */
        int[] getLoads();

        /**
         * @return the time in the ticks of mach_absolute_time
         */
        long toTicks(long nanos);

        /**
         * @return the major version of the iOS that it is of
         */
        int getKernelVersion();

        /**
         * @return whether the dyld shared cache is there, which every process has
         */
        boolean isShared(long address);

        HardwareBreakpoints getHardwareBreakpoints();

    }

    private static final int HOST_INFO = 200;
    private static final int HOST_PROCESSOR_INFO = 204;
    private static final int HOST_STATISTICS = 216;
    private static final int HOST_STATISTICS64 = 219;
    private static final int HOST_GET_SPECIAL_PORT = 412;
    private static final int TASK_THREADS = 3402;
    private static final int MACH_PORTS_REGISTER = 3403;
    private static final int MACH_PORTS_LOOKUP = 3404;
    private static final int TASK_INFO = 3405;
    private static final int TASK_SET_INFO = 3406;
    private static final int TASK_CREATE_IDENTITY_TOKEN = 3457;
    private static final int THREAD_GET_STATE = 3603;
    private static final int THREAD_SET_STATE = 3604;
    private static final int THREAD_SUSPEND = 3605;
    private static final int THREAD_RESUME = 3606;
    private static final int THREAD_INFO = 3612;
    private static final int THREAD_SWAP_EXCEPTION_PORTS = 3615;
    private static final int MACH_VM_PAGE_RANGE_QUERY = 4820;
    private static final int MACH_VM_DEFERRED_RECLAMATION_BUFFER_ALLOCATE = 4822;
    private static final int MACH_VM_DEFERRED_RECLAMATION_BUFFER_FLUSH = 4823;
    private static final int MACH_VM_DEFERRED_RECLAMATION_BUFFER_RESIZE = 4826;
    private static final int TASK_RESTARTABLE_RANGES_REGISTER = 8000;
    private static final int TASK_RESTARTABLE_RANGES_SYNCHRONIZE = 8001;

    private final Emulator<?> emulator;
    private final Source source;
    private final RestartableRanges restartableRanges;
    private final ReclaimRing reclaimRing;
    private final RegisteredPorts registeredPorts = new RegisteredPorts();
    private final long startNanos = System.nanoTime();

    private long residentPeak;
    private long internalPeak;

    public TaskRequests(Emulator<?> emulator, Source source) {
        this.emulator = emulator;
        this.source = source;
        this.restartableRanges = new RestartableRanges(emulator);
        this.reclaimRing = new ReclaimRing(emulator);
    }

    /**
     * @param parent    that of the process which has made this one
     * @param toOwnPort gives the port that this process has for one of its parent, null for none
     */
    public void inherit(TaskRequests parent, UnaryOperator<MachPort> toOwnPort) {
        restartableRanges.inherit(parent.restartableRanges);
        reclaimRing.inherit(parent.reclaimRing);
        registeredPorts.inherit(parent.registeredPorts, toOwnPort);
    }

    /**
     * @return the reply, null for another message
     */
    MachMessage handle(MachMessage request) {
        switch (request.id) {
            case HOST_INFO:
                return getHostInfo(request);
            case HOST_PROCESSOR_INFO:
                return getProcessorInfo(request);
            case HOST_STATISTICS:
            case HOST_STATISTICS64:
                return getHostStatistics(request);
            case HOST_GET_SPECIAL_PORT: // for which it takes the port that only the superuser gets
                return request.createReply(Mach.KERN_INVALID_ARGUMENT);
            case TASK_THREADS:
                return getThreads(request);
            case MACH_PORTS_REGISTER:
                return request.createReply(registeredPorts.register(hasSinglePorts() ? Arrays.asList(request.getRight(0), request.getRight(1), request.getRight(2)) : request.getRights(0)));
            case MACH_PORTS_LOOKUP:
                return registeredPorts.lookUp(request, hasSinglePorts());
            case TASK_INFO:
                return reply(request, KERN_INVALID_ARGUMENT, getTaskInfo(request.getArgument(0), request.getArgument(1)));
            case TASK_SET_INFO:
                return request.createReply(setTaskInfo(request, request.getArgument(0)));
            case TASK_CREATE_IDENTITY_TOKEN: // each is another one, and stands for the task without a right to it
                return request.createReply(new MachPort("identity of the task").makeSend());
            case THREAD_GET_STATE:
                return reply(request, KERN_INVALID_ARGUMENT, getThreadState(request, request.getArgument(0), request.getArgument(1)));
            case THREAD_SET_STATE:
                return request.createReply(setThreadState(request, request.getArgument(0)));
            case THREAD_SUSPEND:
            case THREAD_RESUME:
                return request.createReply(changeThread(request));
            case THREAD_INFO:
                return reply(request, KERN_INVALID_ARGUMENT, getThreadInfo(request, request.getArgument(0), request.getArgument(1)));
            case THREAD_SWAP_EXCEPTION_PORTS: // exceptions only come as signals, and the gadget of Frida takes those then
                return request.createReply(KERN_FAILURE);
            case MACH_VM_PAGE_RANGE_QUERY:
                return request.createReply(KERN_SUCCESS, new Fields().addLongs(queryPages(request.getArguments())).toArray());
            case MACH_VM_DEFERRED_RECLAMATION_BUFFER_ALLOCATE:
                return source.getKernelVersion() < ReclaimRing.VERSION ? request.createReply(ReclaimRing.VM_RECLAIM_NOT_SUPPORTED) : replySample(request, reclaimRing.allocate(request.getArgument(1)));
            case MACH_VM_DEFERRED_RECLAMATION_BUFFER_FLUSH:
                return replySample(request, reclaimRing.flush(request.getArgument(0)));
            case MACH_VM_DEFERRED_RECLAMATION_BUFFER_RESIZE:
                return replySample(request, reclaimRing.resize());
            case TASK_RESTARTABLE_RANGES_REGISTER:
                return request.createReply(restartableRanges.register(request.getArguments()));
            case TASK_RESTARTABLE_RANGES_SYNCHRONIZE:
                return request.createReply(restartableRanges.synchronize(emulator.get(Task.TASK_KEY)));
            default:
                return null;
        }
    }

    /**
     * @return whether the registered ports are one by one in a message, where the older systems have an array of them
     */
    private boolean hasSinglePorts() {
        return source.getKernelVersion() >= 17;
    }

    /**
     * The reply of a routine that gives an array of integers.
     *
     * @param failure the result without any
     */
    private static MachMessage reply(MachMessage request, int failure, int[] values) {
        log.debug("request={}, values={}", request, values);
        if (values == null) {
            return request.createReply(failure);
        }
        int[] array = new int[1 + values.length];
        array[0] = values.length;
        System.arraycopy(values, 0, array, 1, values.length);
        return request.createReply(KERN_SUCCESS, array);
    }

    /**
     * @param value the address of the ring, or how many bytes were taken
     */
    private static MachMessage replySample(MachMessage request, long value) {
        return request.createReply(KERN_SUCCESS, new Fields().addLongs(value, ReclaimRing.getNextSample()).toArray());
    }

    private static final int VM_PAGE_QUERY_PAGE_PRESENT = 0x1;
    private static final int VM_PAGE_QUERY_PAGE_REF = 0x4;
    private static final int VM_PAGE_QUERY_PAGE_DIRTY = 0x8;
    private static final int VM_PAGE_QUERY_PAGE_EXTERNAL = 0x80;
    private static final int VM_PAGE_QUERY_PAGE_CS_VALIDATED = 0x100;

    /**
     * Writes to the guest which pages of a range there are, with which malloc leaves out those that nobody has used yet. Those of memory
     * that can be written count as used here, and the others as pages of a file.
     *
     * @return how many pages there are in the range
     */
    private long queryPages(ByteBuffer arguments) {
        long address = arguments.getLong(), size = arguments.getLong(), dispositions = arguments.getLong(), capacity = arguments.getLong();
        if (size == 0) {
            return capacity;
        }
        int pageSize = emulator.getPageSize();
        long start = address & -pageSize;
        int[] pages = new int[(int) Math.min(capacity, (address + size - start + pageSize - 1) / pageSize)];
        for (MemoryMap map : ((AbstractLoader<?>) emulator.getMemory()).getLayout()) {
            long from = Math.max(0, (map.base - start) / pageSize), to = Math.min(pages.length, (map.base + map.size - start) / pageSize);
            if (from < to && map.prot != UnicornConst.UC_PROT_NONE) {
                Arrays.fill(pages, (int) from, (int) to, VM_PAGE_QUERY_PAGE_PRESENT | VM_PAGE_QUERY_PAGE_REF |
                        ((map.prot & UnicornConst.UC_PROT_WRITE) != 0 ? VM_PAGE_QUERY_PAGE_DIRTY : VM_PAGE_QUERY_PAGE_EXTERNAL | VM_PAGE_QUERY_PAGE_CS_VALIDATED));
            }
        }
        Objects.requireNonNull(UnidbgPointer.pointer(emulator, dispositions)).write(0, pages, 0, pages.length);
        return pages.length;
    }

    /**
     * mach_vm_reclaim_update_kernel_accounting_trap: nothing was taken that malloc did not ask for.
     */
    public int updateReclaimed(Pointer bytes, Pointer nextSample) {
        bytes.setLong(0, 0);
        nextSample.setLong(0, ReclaimRing.getNextSample());
        return KERN_SUCCESS;
    }

    /**
     * Collects the fields of a structure, which is aligned to 4 bytes.
     */
    private static final class Fields {

        private final ByteBuffer buffer = MachMessage.allocate(0x210);

        private Fields addInts(int... values) {
            Arrays.stream(values).forEach(buffer::putInt);
            return this;
        }

        private Fields addLongs(long... values) {
            Arrays.stream(values).forEach(buffer::putLong);
            return this;
        }

        /**
         * Adds a time_value_t.
         */
        private Fields addTime(long nanos) {
            long micros = TimeUnit.NANOSECONDS.toMicros(nanos);
            return addInts((int) (micros / 1000000), (int) (micros % 1000000));
        }

        private Fields addBytes(byte[] bytes) {
            buffer.put(bytes);
            return this;
        }

        private int[] toArray() {
            int[] values = new int[buffer.position() / 4];
            buffer.flip();
            buffer.asIntBuffer().get(values);
            return values;
        }

        /**
         * @param capacity how many the caller has place for
         * @return null when that is not enough
         */
        private int[] toArray(int capacity) {
            int[] values = toArray();
            return capacity < values.length ? null : values;
        }
    }

    private static final int HOST_BASIC_INFO = 1;
    private static final int HOST_SCHED_INFO = 3;
    private static final int HOST_PRIORITY_INFO = 5;
    private static final int HOST_SEMAPHORE_TRAPS = 7;
    private static final int HOST_MACH_MSG_TRAP = 8;
    private static final int HOST_CAN_HAS_DEBUGGER = 11;
    private static final int HOST_PREFERRED_USER_ARCH = 12;

    private static final int BASIC_INFO_FIRST_COUNT = 5; // without what was added since
    private static final int QUANTUM_MILLIS = 10;

    private MachMessage getHostInfo(MachMessage request) {
        int flavor = request.getArgument(0), count = request.getArgument(1);
        if (flavor >= HOST_CAN_HAS_DEBUGGER && source.getKernelVersion() < 10) {
            return request.createReply(KERN_INVALID_ARGUMENT);
        }
        int[] values;
        switch (flavor) {
            case HOST_BASIC_INFO: {
                int processors = source.getProcessors();
                long memory = source.getMemorySize();
                int[] all = new Fields().addInts(processors, processors, (int) memory, source.getProcessorType(), source.getProcessorSubtype(), 0,
                        processors, processors, processors, processors).addLongs(memory).toArray();
                values = count < BASIC_INFO_FIRST_COUNT ? null : count < all.length ? Arrays.copyOf(all, BASIC_INFO_FIRST_COUNT) : all;
                break;
            }
            case HOST_SCHED_INFO:
                values = new Fields().addInts(QUANTUM_MILLIS, QUANTUM_MILLIS).toArray(count);
                break;
            case HOST_PRIORITY_INFO: // of the kernel, the system, the servers, a user, one that is held down, an idle one; and the lowest and the highest
                values = new Fields().addInts(80, 80, 64, 31, 0, 0, 0, 79).toArray(count);
                break;
            case HOST_SEMAPHORE_TRAPS: // whether there are such traps
            case HOST_MACH_MSG_TRAP:
                values = new int[0];
                break;
            case HOST_CAN_HAS_DEBUGGER:
                values = new Fields().addInts(0).toArray(count);
                break;
            case HOST_PREFERRED_USER_ARCH:
                values = new Fields().addInts(source.getProcessorType(), source.getProcessorSubtype()).toArray(count);
                break;
            default:
                log.warn("Unknown flavor of host_info: {}", request);
                return request.createReply(KERN_INVALID_ARGUMENT);
        }
        return reply(request, KERN_FAILURE, values);
    }

    private static final int HOST_LOAD_INFO = 1;
    private static final int HOST_VM_INFO = 2;
    private static final int HOST_CPU_LOAD_INFO = 3;
    private static final int HOST_VM_INFO64 = 4;

    private static final int LOAD_SCALE = 1000;

    /**
     * Pages of 16 KB, as an iPhone 5s has had them after some hours: 1 GB together.
     */
    private static final int FREE = 33180, ACTIVE = 18839, INACTIVE = 3975, WIRED = 7951;
    private static final int SPECULATIVE = 12917; // of the free ones
    private static final int FROM_FILES = 24778, ANONYMOUS = 10954; // of those that are not wired
    private static final int PURGEABLE = 431, PURGED = 0;

    /**
     * How often something happened there.
     */
    private static final int ZERO_FILLS = 784809, REACTIVATIONS = 81, PAGE_INS = 17277, PAGE_OUTS = 0, FAULTS = 1084237, COPIES_ON_WRITE = 42708;
    private static final int LOOKUPS = 2673, HITS = 2;

    private static final int VM_INFO64_COUNT = 38;
    private static final int VM_INFO64_FIRST_COUNT = 24; // without what was added since

    private MachMessage getHostStatistics(MachMessage request) {
        int flavor = request.getArgument(0), count = request.getArgument(1);
        if (flavor == HOST_VM_INFO64 && request.id != HOST_STATISTICS64) {
            return request.createReply(KERN_INVALID_ARGUMENT);
        }
        int[] values;
        switch (flavor) {
            case HOST_VM_INFO64: {
                int[] all = new Fields().addInts(FREE, ACTIVE, INACTIVE, WIRED)
                        .addLongs(ZERO_FILLS, REACTIVATIONS, PAGE_INS, PAGE_OUTS, FAULTS, COPIES_ON_WRITE, LOOKUPS, HITS, PURGED)
                        .addInts(PURGEABLE, SPECULATIVE)
                        .addLongs(0, 0, 0, 0) // what was compressed and swapped
                        .addInts(0, 0, FROM_FILES, ANONYMOUS)
                        .addLongs(0).toArray();
                values = count < VM_INFO64_FIRST_COUNT ? null : Arrays.copyOf(all, count < VM_INFO64_COUNT ? VM_INFO64_FIRST_COUNT : VM_INFO64_COUNT);
                break;
            }
            case HOST_LOAD_INFO: {
                int[] loads = source.getLoads();
                Fields fields = new Fields().addInts(loads);
                for (int load : loads) {
                    fields.addInts(source.getProcessors() * LOAD_SCALE - load); // mach_factor, what was left of the processors
                }
                values = fields.toArray(count);
                break;
            }
            case HOST_VM_INFO:
                values = new Fields().addInts(FREE, ACTIVE, INACTIVE, WIRED, ZERO_FILLS, REACTIVATIONS, PAGE_INS, PAGE_OUTS, FAULTS, COPIES_ON_WRITE,
                        LOOKUPS, HITS, PURGEABLE, PURGED, SPECULATIVE).toArray(count);
                break;
            case HOST_CPU_LOAD_INFO: {
                int[] ticks = new int[CPU_STATES];
                for (int i = 0; i < source.getProcessors(); i++) {
                    int[] some = getProcessorTicks(i);
                    Arrays.setAll(ticks, state -> ticks[state] + some[state]);
                }
                values = new Fields().addInts(ticks).toArray(count);
                break;
            }
            default:
                log.warn("Unknown flavor of host_statistics: {}", request);
                return request.createReply(KERN_INVALID_ARGUMENT);
        }
        return reply(request, KERN_FAILURE, values);
    }

    private static final int CPU_STATES = 4; // user, system, idle and nice
    private static final long NANOS_PER_TICK = TimeUnit.MILLISECONDS.toNanos(10);

    /**
     * The first of them has run the process, as nothing else did since the system started.
     */
    private int[] getProcessorTicks(int processor) {
        long total = System.nanoTime() / NANOS_PER_TICK;
        long busy = processor == 0 ? emulator.getThreadDispatcher().getRunNanos() / NANOS_PER_TICK : 0;
        return new int[]{(int) busy, 0, (int) (total - busy), 0};
    }

    private static final int PROCESSOR_BASIC_INFO = 1;
    private static final int PROCESSOR_CPU_LOAD_INFO = 2;

    /**
     * The numbers of all processors come in one piece of memory.
     */
    private MachMessage getProcessorInfo(MachMessage request) {
        int flavor = request.getArgument(0);
        int processors = source.getProcessors();
        Fields fields = new Fields();
        for (int i = 0; i < processors; i++) {
            switch (flavor) {
                case PROCESSOR_BASIC_INFO:
                    fields.addInts(source.getProcessorType(), source.getProcessorSubtype(), 1, i, i == 0 ? 1 : 0); // it runs, and which one the system started on
                    break;
                case PROCESSOR_CPU_LOAD_INFO:
                    fields.addInts(getProcessorTicks(i));
                    break;
                default:
                    log.warn("Unknown flavor of host_processor_info: {}", request);
                    return request.createReply(KERN_INVALID_ARGUMENT);
            }
        }
        int[] values = fields.toArray();
        ByteBuffer body = MachMessage.allocate(MachMessage.COUNT_SIZE + MessageDescriptor.Memory.SIZE + MachMessage.NDR_SIZE + 8);
        body.putInt(1);
        body.position(MachMessage.COUNT_SIZE + MessageDescriptor.Memory.SIZE);
        MachMessage.putNdr(body).putInt(processors).putInt(values.length);
        return request.createReply(true, body.array(), Collections.singletonList(
                new MessageDescriptor.Memory(MachMessage.COUNT_SIZE, toBytes(values), MACH_MSG_VIRTUAL_COPY)));
    }

    private static byte[] toBytes(int[] values) {
        ByteBuffer buffer = MachMessage.allocate(values.length * 4);
        Arrays.stream(values).forEach(buffer::putInt);
        return buffer.array();
    }

    /**
     * @return a task for each thread that is there, the main one first
     */
    private List<Task> getThreads() {
        List<Task> threads = new ArrayList<>();
        for (Task task : emulator.getThreadDispatcher().getTaskList()) {
            if (task.isMainThread() || task.isFinish()) {
                continue;
            }
            threads.add(task);
        }
        Task main = emulator.getThreadDispatcher().getTask(0);
        if (main != null) { // else it has returned to Java
            threads.add(0, main);
        }
        return threads;
    }

    private static int getThreadId(Task thread) {
        return thread.isMainThread() ? 0 : thread.getId();
    }

    private MachMessage getThreads(MachMessage request) {
        return request.createArrayReply(getThreads().stream().map(thread -> source.getThreadPort(getThreadId(thread)).makeSend()).toArray(PortRight[]::new));
    }

    /**
     * How much memory the process has. The libraries of a firmware are not counted as its own.
     */
    private final class Usage {

        private long virtual, internal, external;
        private int regions;

        private Usage() {
            for (MemoryMap map : emulator.getMemory().getMemoryMap()) {
                virtual += map.size;
                regions++;
                if (map.reserved || source.isShared(map.base)) {
                    continue;
                }
                if ((map.prot & UnicornConst.UC_PROT_WRITE) != 0) {
                    internal += map.size;
                } else { // what comes from the file of a library
                    external += map.size;
                }
            }
            residentPeak = Math.max(residentPeak, getResident());
            internalPeak = Math.max(internalPeak, internal);
        }

        private long getResident() {
            return internal + external;
        }
    }

    /**
     * @return the most memory that the process had whenever somebody asked, in bytes
     */
    public long getResidentPeak() {
        new Usage();
        return residentPeak;
    }

    private static final long MAX_ADDRESS = 0xfc0000000L;

    private static final int TASK_ABSOLUTETIME_INFO = 1;
    private static final int TASK_EVENTS_INFO = 2;
    private static final int TASK_THREAD_TIMES_INFO = 3;
    private static final int TASK_BASIC_INFO_32 = 4;
    private static final int TASK_BASIC_INFO_64 = 5; // is the same for the kernel of an ARM device
    private static final int TASK_BASIC2_INFO_32 = 6;
    private static final int TASK_KERNELMEMORY_INFO = 7;
    private static final int TASK_SECURITY_TOKEN = 13;
    private static final int TASK_AUDIT_TOKEN = 15;
    private static final int TASK_AFFINITY_TAG_INFO = 16;
    private static final int TASK_DYLD_INFO = 17;
    private static final int TASK_BASIC_INFO_64_2 = 18; // what the headers call TASK_BASIC_INFO_64
    private static final int MACH_TASK_BASIC_INFO = 20;
    private static final int TASK_POWER_INFO = 21;
    private static final int TASK_VM_INFO = 22;
    private static final int TASK_VM_INFO_PURGEABLE = 23;

    private static final int TASK_DYLD_ALL_IMAGE_INFO_64 = 1;
    private static final int DYLD_INFO_FIRST_COUNT = 4; // without the format

    private static final int VM_INFO_FIRST_COUNT = 36;
    private static final int VM_INFO_FOOTPRINT_COUNT = 38;
    private static final int VM_INFO_COUNT = 42;

    private static final int POLICY_TIMESHARE = 1;

    private static final int TASK_TRACE_MEMORY_INFO = 24;

    private static int setTaskInfo(MachMessage request, int flavor) {
        if (flavor == TASK_TRACE_MEMORY_INFO) { // libdispatch of iOS 8 and 9 has a buffer for activities only when the kernel collects them
            return KERN_NOT_SUPPORTED;
        }
        log.warn("Unknown flavor of task_set_info: {}", request);
        return KERN_INVALID_ARGUMENT;
    }

    private int[] getTaskInfo(int flavor, int count) {
        ThreadDispatcher dispatcher = emulator.getThreadDispatcher();
        long total = dispatcher.getRunNanos();
        long alive = getThreads().stream().mapToLong(dispatcher::getRunNanos).sum();
        total = Math.max(total, alive); // the thread that asks has run since
        long ended = total - alive; // the time of the threads that are no more
        switch (flavor) {
            case TASK_ABSOLUTETIME_INFO:
                return new Fields().addLongs(source.toTicks(total), 0, source.toTicks(alive), 0).toArray(count);
            case TASK_EVENTS_INFO:
                return new Fields().addInts(732, 1, 114, 73, 36, 145, 175, 10).toArray(count); // what a small program had on a device
            case TASK_THREAD_TIMES_INFO:
                return new Fields().addTime(alive).addTime(0).toArray(count);
            case TASK_BASIC_INFO_32:
            case TASK_BASIC_INFO_64:
            case TASK_BASIC2_INFO_32: {
                Usage usage = new Usage();
                long resident = flavor == TASK_BASIC2_INFO_32 ? residentPeak : usage.getResident();
                return new Fields().addInts(0, (int) usage.virtual, (int) resident).addTime(ended).addTime(0).addInts(POLICY_TIMESHARE).toArray(count);
            }
            case TASK_BASIC_INFO_64_2: {
                Usage usage = new Usage();
                return new Fields().addInts(0).addLongs(usage.virtual, usage.getResident()).addTime(ended).addTime(0).addInts(POLICY_TIMESHARE).toArray(count);
            }
            case MACH_TASK_BASIC_INFO: {
                Usage usage = new Usage();
                return new Fields().addLongs(usage.virtual, usage.getResident(), residentPeak).addTime(ended).addTime(0).addInts(POLICY_TIMESHARE, 0).toArray(count);
            }
            case TASK_KERNELMEMORY_INFO:
                return new Fields().addLongs(0x41310, 0x2f400, 0x1b8b0, 0x19830).toArray(count); // of the same program
            case TASK_SECURITY_TOKEN: {
                int[] token = source.getAuditToken();
                return new Fields().addInts(token[1], token[2]).toArray(count); // the effective uid and gid
            }
            case TASK_AUDIT_TOKEN:
                return new Fields().addInts(source.getAuditToken()).toArray(count);
            case TASK_AFFINITY_TAG_INFO:
                return new Fields().addInts(0, 0, 0, 0).toArray(count);
            case TASK_DYLD_INFO: {
                if (emulator.getSyscallHandler().isVerbose()) {
                    System.out.printf("task_info TASK_DYLD_INFO called from %s%n", emulator.getContext().getLRPointer());
                }
                int[] values = new Fields().addLongs(source.getImageInfos().peer, source.getImageInfosSize()).addInts(TASK_DYLD_ALL_IMAGE_INFO_64).toArray();
                return count < DYLD_INFO_FIRST_COUNT ? null : Arrays.copyOf(values, Math.min(count, values.length));
            }
            case TASK_POWER_INFO:
                return new Fields().addLongs(source.toTicks(total), 0, 0, 0, 0, 0).toArray(count); // no wakeups
            case TASK_VM_INFO:
            case TASK_VM_INFO_PURGEABLE:
                return getMemoryInfo(count);
            default:
                log.warn("Unknown flavor of task_info: flavor={}, count={}", flavor, count);
                return null;
        }
    }

    private int[] getMemoryInfo(int count) {
        if (count < VM_INFO_FIRST_COUNT) {
            return null;
        }
        Usage usage = new Usage();
        int[] values = new Fields().addLongs(usage.virtual).addInts(usage.regions, emulator.getPageSize())
                .addLongs(usage.getResident(), residentPeak)
                .addLongs(0, 0) // of devices
                .addLongs(usage.internal, internalPeak, usage.external, usage.external)
                .addLongs(0, 0) // that can be used again
                .addLongs(0, 0, 0) // purgeable
                .addLongs(0, 0, 0) // compressed
                .addLongs(usage.internal) // phys_footprint, what the limit of an app is about
                .addLongs(emulator.getPageSize(), MAX_ADDRESS).toArray();
        int version = source.getKernelVersion();
        int known = version < 9 ? VM_INFO_FIRST_COUNT : version < 10 ? VM_INFO_FOOTPRINT_COUNT : VM_INFO_COUNT;
        return Arrays.copyOf(values, count >= known ? known : count < VM_INFO_FOOTPRINT_COUNT ? VM_INFO_FIRST_COUNT : VM_INFO_FOOTPRINT_COUNT);
    }

    /**
     * @return the thread that a request is for, null for one that has ended
     */
    private Task getThread(MachMessage request) {
        MachPort port = request.destination.port;
        return port instanceof ThreadPort ? emulator.getThreadDispatcher().getTask(((ThreadPort) port).getThreadId()) : null;
    }

    private boolean isRunning(Task thread) {
        Task current = emulator.get(Task.TASK_KEY);
        return current == null || getThreadId(current) == getThreadId(thread);
    }

    private int changeThread(MachMessage request) {
        Task thread = getThread(request);
        if (thread == null) {
            return KERN_TERMINATED;
        }
        if (request.id == THREAD_RESUME) {
            return thread.resume() ? KERN_SUCCESS : KERN_FAILURE;
        }
        if (isRunning(thread)) {
            log.warn("A thread that suspends itself goes on: {}, LR={}", thread, emulator.getContext().getLRPointer());
            return KERN_FAILURE;
        }
        thread.suspend();
        return KERN_SUCCESS;
    }

    private static final int THREAD_BASIC_INFO = 3;
    private static final int THREAD_IDENTIFIER_INFO = 4;
    private static final int THREAD_EXTENDED_INFO = 5;

    private static final int TH_USAGE_SCALE = 1000;
    private static final int TH_STATE_RUNNING = 1, TH_STATE_STOPPED = 2, TH_STATE_WAITING = 3;

    private static final int PRIORITY = 31, MAX_PRIORITY = 63;
    private static final int NAME_SIZE = 64;

    private int[] getThreadInfo(MachMessage request, int flavor, int count) {
        Task thread = getThread(request);
        if (thread == null) {
            return null;
        }
        long nanos = emulator.getThreadDispatcher().getRunNanos(thread);
        int usage = (int) Math.min(TH_USAGE_SCALE, nanos * TH_USAGE_SCALE / (System.nanoTime() - startNanos)); // since the start, a kernel lets the past fade
        int state = thread.getSuspensions() > 0 ? TH_STATE_STOPPED : isRunning(thread) || thread.canDispatch() ? TH_STATE_RUNNING : TH_STATE_WAITING;
        switch (flavor) {
            case THREAD_BASIC_INFO:
                return new Fields().addTime(nanos).addTime(0).addInts(usage, POLICY_TIMESHARE, state, 0, thread.getSuspensions(), 0).toArray(count);
            case THREAD_IDENTIFIER_INFO: {
                long data = getThreadData(thread);
                return new Fields().addLongs(thread.isMainThread() ? emulator.getPid() : thread.getId(), data, data == 0 ? 0 : data + source.getDispatchQueueOffset()).toArray(count);
            }
            case THREAD_EXTENDED_INFO:
                if (source.getKernelVersion() >= 9) {
                    byte[] name = Arrays.copyOf(source.getThreadPort(getThreadId(thread)).getThreadName().getBytes(StandardCharsets.UTF_8), NAME_SIZE);
                    return new Fields().addLongs(nanos, 0).addInts(usage, POLICY_TIMESHARE, state, 0, 0, PRIORITY, PRIORITY, MAX_PRIORITY).addBytes(name).toArray(count);
                }
            default:
                log.warn("Unknown flavor of thread_info: flavor={}, count={}", flavor, count);
                return null;
        }
    }

    private static final int ARM_THREAD_STATE = 1, ARM_THREAD_STATE64 = 6, ARM_DEBUG_STATE64 = 15, ARM_NEON_STATE64 = 17;
    private static final int ARM_THREAD_STATE64_COUNT = 68;

    /** x0 to x28, fp, lr, sp and pc, which cpsr and flags follow */
    private static final int[] REGISTERS = new int[33];

    static {
        for (int i = 0; i < 29; i++) {
            REGISTERS[i] = Arm64Const.UC_ARM64_REG_X0 + i;
        }
        REGISTERS[29] = Arm64Const.UC_ARM64_REG_FP;
        REGISTERS[30] = Arm64Const.UC_ARM64_REG_LR;
        REGISTERS[31] = Arm64Const.UC_ARM64_REG_SP;
        REGISTERS[32] = Arm64Const.UC_ARM64_REG_PC;
    }

    /**
     * @return the registers of a thread, which are all 0 before it runs
     */
    private int[] getThreadState(MachMessage request, int flavor, int count) {
        Task thread = getThread(request);
        if (thread == null) {
            return null;
        }
        Fields state = new Fields();
        switch (flavor) {
            case ARM_THREAD_STATE: // which has either of the states behind the flavor and the size of it
                state.addInts(ARM_THREAD_STATE64, ARM_THREAD_STATE64_COUNT);
            case ARM_THREAD_STATE64: {
                long[] registers = new long[REGISTERS.length];
                int[] flags = new int[2];
                readRegisters(thread, backend -> {
                    for (int i = 0; i < registers.length; i++) {
                        registers[i] = backend.reg_read(REGISTERS[i]).longValue();
                    }
                    flags[0] = backend.reg_read(Arm64Const.UC_ARM64_REG_NZCV).intValue();
                });
                return state.addLongs(registers).addInts(flags).toArray(count);
            }
            case ARM_NEON_STATE64: {
                byte[] vectors = new byte[VECTORS * 16];
                int[] status = new int[4]; // fpsr, fpcr and what aligns the structure
                readRegisters(thread, backend -> {
                    for (int i = 0; i < VECTORS; i++) {
                        System.arraycopy(backend.reg_read_vector(Arm64Const.UC_ARM64_REG_Q0 + i), 0, vectors, i * 16, 16);
                    }
                    status[0] = backend.reg_read(Arm64Const.UC_ARM64_REG_FPSR).intValue();
                    status[1] = backend.reg_read(Arm64Const.UC_ARM64_REG_FPCR).intValue();
                });
                return state.addBytes(vectors).addInts(status).toArray(count);
            }
            case ARM_DEBUG_STATE64: {
                DebugRegisters registers = source.getHardwareBreakpoints().get(thread);
                return state.addLongs(registers.breakpointAddresses).addLongs(registers.breakpointControls).
                        addLongs(registers.watchpointAddresses).addLongs(registers.watchpointControls).addLongs(0).toArray(count);
            }
            default:
                log.warn("Unknown flavor of thread_get_state: flavor={}, count={}", flavor, count);
                return null;
        }
    }

    private static final int VECTORS = 32;

    /**
     * Changes the registers of a thread. One that waits in a system call goes on waiting, and has the result of that in x0 afterwards.
     */
    private int setThreadState(MachMessage request, int flavor) {
        Task thread = getThread(request);
        if (thread == null) {
            return KERN_TERMINATED;
        }
        ByteBuffer state = request.getArguments();
        state.position(8); // the flavor and the count
        if (flavor == ARM_DEBUG_STATE64) {
            return setDebugState(thread, state);
        }
        if (!thread.isContextSaved() || isRunning(thread) || flavor != ARM_NEON_STATE64 && flavor != ARM_THREAD_STATE64 && flavor != ARM_THREAD_STATE) {
            log.warn("Unsupported thread_set_state: flavor={}, thread={}, message={}, LR={}", flavor, thread, request, emulator.getContext().getLRPointer());
            return KERN_INVALID_ARGUMENT;
        }
        if (flavor == ARM_THREAD_STATE) {
            state.position(state.position() + 8);
        }
        Backend backend = emulator.getBackend();
        thread.withContext(emulator, () -> {
            if (flavor == ARM_NEON_STATE64) {
                byte[] vector = new byte[16];
                for (int i = 0; i < VECTORS; i++) {
                    state.get(vector);
                    backend.reg_write_vector(Arm64Const.UC_ARM64_REG_Q0 + i, vector);
                }
                backend.reg_write(Arm64Const.UC_ARM64_REG_FPSR, state.getInt());
                backend.reg_write(Arm64Const.UC_ARM64_REG_FPCR, state.getInt());
            } else {
                for (int register : REGISTERS) {
                    backend.reg_write(register, state.getLong());
                }
                backend.reg_write(Arm64Const.UC_ARM64_REG_NZCV, state.getInt() & 0xf0000000L);
            }
            thread.saveContext(emulator);
        });
        return KERN_SUCCESS;
    }

    /* Of DBGBCR and DBGWCR */
    private static final long CONTEXT_BREAKPOINT = 1 << 21, LINKED = 1 << 20;
    private static final long BREAKPOINT_FIELDS = 0x1e1, WATCHPOINT_FIELDS = 0x1f001ff9; // that a thread can change

    private static final int SINGLE_STEP = 1; // of MDSCR

    /**
     * Sets the hardware breakpoints and watchpoints of a thread, also of the one that asks for it. See machine_thread_set_state in
     * osfmk/arm64/status.c of XNU, which takes all of them out once none is on.
     */
    private int setDebugState(Task thread, ByteBuffer state) {
        DebugRegisters registers = new DebugRegisters();
        for (long[] values : new long[][]{registers.breakpointAddresses, registers.breakpointControls, registers.watchpointAddresses, registers.watchpointControls}) {
            for (int i = 0; i < values.length; i++) {
                values[i] = state.getLong();
            }
        }
        long control = state.getLong();
        if ((control & SINGLE_STEP) != 0) {
            log.warn("thread_set_state has no single step: thread={}, mdscr=0x{}, LR={}", thread, Long.toHexString(control), emulator.getContext().getLRPointer());
            return KERN_INVALID_ARGUMENT;
        }
        boolean inUse = false;
        for (int i = 0; i < DebugRegisters.COUNT; i++) {
            long breakpoint = registers.breakpointControls[i], watchpoint = registers.watchpointControls[i];
            if ((breakpoint & (CONTEXT_BREAKPOINT | LINKED)) != 0 || (watchpoint & LINKED) != 0) {
                return KERN_PROTECTION_FAILURE;
            }
            inUse |= ((breakpoint | watchpoint) & DebugRegisters.ENABLED) != 0;
            registers.breakpointAddresses[i] &= -4;
            registers.breakpointControls[i] = breakpoint & BREAKPOINT_FIELDS | DebugRegisters.USER;
            registers.watchpointAddresses[i] &= -4;
            registers.watchpointControls[i] = watchpoint & WATCHPOINT_FIELDS | DebugRegisters.USER;
        }
        return source.getHardwareBreakpoints().set(thread, inUse ? registers : new DebugRegisters()) ? KERN_SUCCESS : KERN_NO_SPACE;
    }

    /**
     * @return what TPIDRRO_EL0 holds for the thread, 0 before it runs
     */
    private long getThreadData(Task thread) {
        long[] data = new long[1];
        readRegisters(thread, backend -> data[0] = backend.reg_read(Arm64Const.UC_ARM64_REG_TPIDRRO_EL0).longValue());
        return data[0];
    }

    /**
     * Has the registers of a thread read, unless it has not run yet.
     */
    private void readRegisters(Task thread, Consumer<Backend> reader) {
        Backend backend = emulator.getBackend();
        if (isRunning(thread)) {
            reader.accept(backend);
        } else if (thread.isContextSaved()) {
            thread.withContext(emulator, () -> reader.accept(backend));
        }
    }

}
