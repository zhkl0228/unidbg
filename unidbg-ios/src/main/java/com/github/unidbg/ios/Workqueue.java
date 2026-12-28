package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.kevent.Priority;
import com.github.unidbg.ios.kevent.StartFlags;
import com.github.unidbg.ios.kevent.ThreadEvents;
import com.github.unidbg.ios.kevent.WorkqueueEvents;
import com.github.unidbg.ios.kevent.Workloop;
import com.github.unidbg.ios.mach.MachMessenger;
import com.github.unidbg.ios.thread.WorkqueueThread;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.ThreadContextSwitchException;
import com.github.unidbg.ios.signal.Signals;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.signal.UnixSigSet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The threads that the kernel makes for libdispatch: as many as it asks for to run its blocks, and since iOS 8 also one
 * whenever an event has come that it waits for.
 */
final class Workqueue implements WorkqueueThread.WorkSource, StartFlags {

    private static final Logger log = LoggerFactory.getLogger(Workqueue.class);

    private final Emulator<DarwinFileIO> emulator;
    private final DarwinSyscallHandler syscallHandler;
    private final Map<Integer, DarwinFileIO> files;
    private final MachMessenger messenger;
    private final UnidbgPointer start;
    private final boolean later;

    private final Deque<Integer> requests = new ArrayDeque<>(); // what start_wqthread is told for each
    private final Deque<WorkqueueThread> idleThreads = new ArrayDeque<>();
    private final Map<WorkqueueThread, Integer> cooperativeThreads = new HashMap<>(); // with their quality of service
    private WorkqueueEvents events; // null until the guest registers one
    private final Map<Long, Workloop> loops = new LinkedHashMap<>();

    /**
     * @param files the open files of the process
     * @param start start_wqthread of libsystem_pthread
     * @param later whether the kernel is newer than that of iOS 7
     */
    Workqueue(Emulator<DarwinFileIO> emulator, DarwinSyscallHandler syscallHandler, Map<Integer, DarwinFileIO> files, MachMessenger messenger, UnidbgPointer start, boolean later) {
        this.emulator = emulator;
        this.syscallHandler = syscallHandler;
        this.files = files;
        this.messenger = messenger;
        this.start = start;
        this.later = later;
    }

    /**
     * Libdispatch has blocks to run on so many threads more.
     *
     * @param priority    pthread_priority_t, or on iOS 7 what start_wqthread is to be told
     * @param cooperative whether they are for the tasks of Swift
     * @return 0 or the negative errno
     */
    int requestThreads(int count, int priority, boolean cooperative) {
        int flags = priority;
        if (later) {
            int qos = Priority.getRequestedQos(priority);
            if (qos == 0) {
                return -UnixEmulator.EINVAL;
            }
            flags = StartFlags.forQos(qos, Priority.isOvercommit(priority)) | (cooperative ? WQ_FLAG_THREAD_COOPERATIVE : 0);
        }
        if (!syscallHandler.isThreadDispatcherEnabled()) {
            log.info("No thread runs the blocks of a global queue without the thread dispatcher: count={}, priority=0x{}, LR={}", count, Integer.toHexString(priority), emulator.getContext().getLRPointer());
            return 0;
        }
        for (int i = 0; i < count; i++) {
            requests.add(flags | WQ_FLAG_THREAD_NEWSPI);
        }
        addThreads();
        return 0;
    }

    /**
     * @return the first one that a thread may run for now, null for none
     */
    private Integer findRequest() {
        for (Integer request : requests) {
            if ((request & WQ_FLAG_THREAD_COOPERATIVE) == 0 || mayCooperate(StartFlags.getQos(request))) {
                return request;
            }
        }
        return null;
    }

    /**
     * There are no more such threads than processors, as what runs on them does not wait for each other. Only one for something more
     * urgent, or for a quality of service that has none, comes all the same.
     */
    private boolean mayCooperate(int qos) {
        Collection<Integer> threads = cooperativeThreads.values();
        return threads.stream().filter(other -> other >= qos).count() < syscallHandler.getHwNcpu() || !threads.contains(qos);
    }

    /**
     * Makes the threads that are missing. One waits for the next event as soon as there may be any, or for its turn to cooperate.
     */
    private void addThreads() {
        int count = (int) requests.stream().filter(request -> (request & WQ_FLAG_THREAD_COOPERATIVE) == 0).count();
        if (events != null || !loops.isEmpty() || count < requests.size()) {
            count++;
        }
        while (idleThreads.size() < count && syscallHandler.isThreadDispatcherEnabled()) {
            WorkqueueThread thread = syscallHandler.createWorkqueueThread(emulator, this, start);
            emulator.getThreadDispatcher().addThread(thread);
            thread.setSigMaskSet(new UnixSigSet(Signals.WORKER_MASK)); // not that of the thread that needs it
            idleThreads.add(thread);
        }
    }

    /**
     * @return those that a thread has yet to come for, null for none
     */
    private ThreadEvents findEvents() {
        for (Workloop loop : loops.values()) {
            if (loop.needsThread()) {
                return loop;
            }
        }
        if (events != null) {
            for (ThreadEvents bucket : events.getBuckets()) {
                if (bucket.needsThread()) {
                    return bucket;
                }
            }
        }
        return null;
    }

    @Override
    public boolean hasWorkFor(WorkqueueThread thread) {
        return thread == idleThreads.peek() && (findRequest() != null || findEvents() != null);
    }

    @Override
    public void assignWork(WorkqueueThread thread) {
        idleThreads.remove(thread);
        Integer request = findRequest();
        if (request != null) {
            requests.remove(request);
            if ((request & WQ_FLAG_THREAD_COOPERATIVE) != 0) {
                cooperativeThreads.put(thread, StartFlags.getQos(request));
            }
            thread.setWork(request, null);
        } else {
            ThreadEvents events = findEvents();
            thread.setWork(events.getStartFlags(), events);
        }
        addThreads();
        log.debug("assignWork thread={}", thread);
    }

    /**
     * A thread has done its work.
     *
     * @param changelist changes of the events that it was for, of which there may be more now
     * @return the negative errno
     */
    int returnThread(WorkqueueThread thread, UnidbgPointer changelist, int nchanges) {
        if (changelist != null && nchanges != 0 && thread.getEvents() == null) {
            return -UnixEmulator.EINVAL;
        }
        cooperativeThreads.remove(thread);
        thread.setSigMaskSet(new UnixSigSet(Signals.WORKER_MASK));
        if (thread.getEvents() == null || !thread.continueWithEvents(emulator, changelist, nchanges)) {
            removeUnusedLoops();
            thread.park(emulator);
            idleThreads.push(thread);
        }
        throw new ThreadContextSwitchException();
    }

    /**
     * A thread goes on without the events that it came for, which another one may come for from now on.
     *
     * @return the negative errno
     */
    int releaseEvents(WorkqueueThread thread) {
        ThreadEvents events = thread.getEvents();
        if (events == null) {
            return -UnixEmulator.EALREADY;
        }
        if (events instanceof Workloop || (events.getStartFlags() & WQ_FLAG_THREAD_EVENT_MANAGER) != 0) {
            return -UnixEmulator.EINVAL;
        }
        thread.releaseEvents();
        return 0;
    }

    private void removeUnusedLoops() {
        loops.values().removeIf(Workloop::isUnused);
    }

    /**
     * @return the events that no serial queue has to itself
     */
    WorkqueueEvents getEvents() {
        if (events == null) {
            events = new WorkqueueEvents(emulator, files, messenger);
            addThreads();
        }
        return events;
    }

    /**
     * @return null when there is none
     */
    Workloop getLoop(long id) {
        return loops.get(id);
    }

    /**
     * Has {@link #releaseLoop} to follow.
     */
    Workloop createLoop(long id) {
        Workloop loop = new Workloop(emulator, files, messenger, id, () -> syscallHandler.getCurrentThreadPort(emulator));
        loops.put(id, loop);
        addThreads();
        return loop;
    }

    /**
     * Forgets a loop that nobody waits for any more.
     */
    void releaseLoop(Workloop loop) {
        if (loop.isUnused()) {
            loops.remove(loop.getId());
        }
    }

    /**
     * The process gets a signal.
     */
    void onSignal(int signum) {
        if (events != null) {
            events.onSignal(signum);
        }
        loops.values().forEach(loop -> loop.onSignal(signum));
    }

}
