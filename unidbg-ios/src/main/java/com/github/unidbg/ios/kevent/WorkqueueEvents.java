package com.github.unidbg.ios.kevent;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.mach.MachMessenger;
import com.github.unidbg.ios.mach.ThreadPort;
import com.sun.jna.Pointer;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * The events of libdispatch that no serial queue has to itself, for which it opens a kqueue on iOS 7. The kernel has one
 * thread at a time come for those of each quality of service, and for those of the event manager.
 */
public final class WorkqueueEvents extends EventQueue {

    private final List<ThreadEvents> buckets = new ArrayList<>();

    public WorkqueueEvents(Emulator<?> emulator, Map<Integer, DarwinFileIO> files, MachMessenger messenger) {
        super(emulator, files, messenger, true);
        for (int qos = Priority.QOS_MANAGER; qos > 0; qos--) {
            buckets.add(new Bucket(qos));
        }
    }

    /**
     * @return the most urgent ones first
     */
    public List<ThreadEvents> getBuckets() {
        return Collections.unmodifiableList(buckets);
    }

    public int change(Pointer changelist, int nchanges, Pointer eventlist, int nevents) {
        return change(KEventFormat.KEVENT_QOS, changelist, nchanges, eventlist, nevents);
    }

    /**
     * An event without a quality of service is for the event manager.
     */
    @Override
    int getPriority(KEvent kev) {
        int priority = Priority.normalize(kev.getQos());
        return priority == 0 ? Priority.EVENT_MANAGER : priority;
    }

    private class Bucket implements ThreadEvents, StartFlags {

        private final int qos;
        private ThreadPort thread;

        Bucket(int qos) {
            this.qos = qos;
        }

        private boolean contains(Knote note) {
            int noteQos = Priority.getQos(note.getPriority());
            return (noteQos == 0 ? Priority.QOS_MANAGER : noteQos) == qos;
        }

        @Override
        public boolean needsThread() {
            return thread == null && hasEvent(this::contains);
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
            return WQ_FLAG_THREAD_NEWSPI | WQ_FLAG_THREAD_KEVENT | (qos == Priority.QOS_MANAGER ? WQ_FLAG_THREAD_EVENT_MANAGER : StartFlags.forQos(qos, false));
        }

        @Override
        public int change(Pointer changelist, int nchanges, Pointer eventlist, int nevents) {
            return WorkqueueEvents.this.change(changelist, nchanges, eventlist, nevents);
        }

        @Override
        public int getEvents(Pointer eventlist, int nevents, MessageArea area) {
            return WorkqueueEvents.this.getEvents(KEventFormat.KEVENT_QOS, eventlist, nevents, area, this::contains);
        }

    }

}
