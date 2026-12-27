package com.github.unidbg.ios.kevent;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.mach.MachMessenger;
import com.github.unidbg.ios.mach.ThreadPort;
import com.sun.jna.Pointer;

import java.util.Map;
import java.util.function.Supplier;

/**
 * What libdispatch has in place of a kqueue for each serial queue since iOS 11: the events of the sources of the queue, and
 * the request for a thread that runs its blocks. The kernel has one thread at a time come for them.
 */
public final class Workloop extends EventQueue implements ThreadEvents, StartFlags {

    private final long id;
    private final Supplier<ThreadPort> currentThread;

    private ThreadPort owner; // which has the queue without having come for it, null for none
    private ThreadPort thread;
    private boolean overcommit;

    /**
     * @param id the address of the queue
     * @param currentThread gives the port of the thread that runs
     */
    public Workloop(Emulator<?> emulator, Map<Integer, DarwinFileIO> files, MachMessenger messenger, long id, Supplier<ThreadPort> currentThread) {
        super(emulator, files, messenger, true);
        this.id = id;
        this.currentThread = currentThread;
    }

    public long getId() {
        return id;
    }

    ThreadPort getCurrentThread() {
        return currentThread.get();
    }

    ThreadPort getOwner() {
        return owner;
    }

    void setOwner(ThreadPort owner) {
        this.owner = owner == thread ? null : owner;
    }

    boolean hasThreadRequest() {
        return notes.stream().anyMatch(note -> note instanceof WorkloopKnote && ((WorkloopKnote) note).isThreadRequest());
    }

    /**
     * @return whether nothing is left that somebody waits for
     */
    public boolean isUnused() {
        return notes.isEmpty() && thread == null;
    }

    private WorkloopKnote waiting;

    void setWaiting(WorkloopKnote note) {
        waiting = note;
    }

    /**
     * @return what the thread that made the last change has to wait for, null for nothing
     */
    public WorkloopKnote takeWaiting() {
        WorkloopKnote note = waiting;
        waiting = null;
        return note;
    }

    @Override
    public boolean needsThread() {
        return thread == null && owner == null && hasEvent(note -> true);
    }

    @Override
    public ThreadPort getThread() {
        return thread;
    }

    @Override
    public void setThread(ThreadPort thread) {
        this.thread = thread;
    }

    @Override
    public int getStartFlags() {
        int qos = notes.stream().filter(note -> note.hasEvent() || note instanceof WorkloopKnote).mapToInt(note -> Priority.getQos(note.getPriority())).max().orElse(0);
        return WQ_FLAG_THREAD_NEWSPI | WQ_FLAG_THREAD_KEVENT | WQ_FLAG_THREAD_WORKLOOP | StartFlags.forQos(qos, overcommit);
    }

    @Override
    public int change(Pointer changelist, int nchanges, Pointer eventlist, int nevents) {
        return change(KEventFormat.KEVENT_QOS, changelist, nchanges, eventlist, nevents);
    }

    @Override
    public int getEvents(Pointer eventlist, int nevents, MessageArea area) {
        return getEvents(KEventFormat.KEVENT_QOS, eventlist, nevents, area, note -> true);
    }

    /**
     * Every event is for a thread with a quality of service.
     */
    @Override
    boolean hasPriority(Knote note, KEvent kev) {
        return Priority.getQos(note == null ? kev.getQos() : note.getPriority()) != 0;
    }

    @Override
    int getPriority(KEvent kev) {
        int priority = Priority.normalize(kev.getQos());
        overcommit |= Priority.isOvercommit(priority);
        return priority;
    }

    /**
     * An event is deleted with EV_ADD as well when the guest does not know whether it is there.
     */
    @Override
    int getDeleteResult(KEvent kev) {
        return (kev.flags & EV_ADD) != 0 ? 0 : super.getDeleteResult(kev);
    }

    @Override
    int addWorkloopNote(KEvent kev) {
        WorkloopKnote note = new WorkloopKnote(kev, this);
        int result = note.attach(kev);
        if (result == 0) {
            add(note, kev);
        }
        return result == Knote.KEPT ? 0 : result;
    }

    @Override
    public String toString() {
        return "Workloop{id=0x" + Long.toHexString(id) + ", owner=" + owner + ", thread=" + thread + '}';
    }

}
