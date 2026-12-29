package com.github.unidbg.ios.thread;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.ios.kevent.MessageArea;
import com.github.unidbg.ios.kevent.StartFlags;
import com.github.unidbg.ios.kevent.ThreadEvents;
import com.github.unidbg.ios.kevent.Workloop;
import com.github.unidbg.ios.mach.ThreadPort;
import com.github.unidbg.memory.MemoryBlock;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.AbstractWaiter;
import com.github.unidbg.thread.ThreadTask;
import com.sun.jna.Pointer;
import unicorn.Arm64Const;

/**
 * A thread that the kernel makes for libdispatch, which runs the blocks of the global queues on it, and since iOS 8 also gets
 * events on it. When nothing is left it goes back to the kernel, which runs it from its start again for the next work.
 */
public class WorkqueueThread extends ThreadTask implements StartFlags {

    /**
     * Has the work for the threads.
     */
    public interface WorkSource {

        /**
         * @return whether there is some for a thread that has none
         */
        boolean hasWorkFor(WorkqueueThread thread);

        /**
         * Gives it to the thread with {@link WorkqueueThread#setWork}. Only when there is some.
         */
        void assignWork(WorkqueueThread thread);

    }

    private static final int STACK_SIZE = 0x80000; // what _pthread_wqthread takes it to have
    private static final int STACK_ALIGNMENT = 16;
    private static final int RED_ZONE = 0x80;

    private static final int EVENT_SIZE = 72; // of kevent_qos_s
    private static final int MAX_EVENTS = 16;
    private static final int MESSAGE_AREA_SIZE = 0x8000;

    private final WorkSource source;
    private final ThreadPort port;
    private final int threadPort;
    private final UnidbgPointer start;
    private final int pthreadSize;
    private final long tsdOffset;
    private final int version;

    private UnidbgPointer stack;
    private UnidbgPointer thread;

    private int flags;
    private ThreadEvents events; // that it is for, null for blocks
    private int eventCount;
    private long stackTop;

    /**
     * @param threadPort the name of its port, of which it gets the reference
     * @param start      start_wqthread of libsystem_pthread
     * @param tsdOffset  that of its data in the struct pthread
     * @param version    of the system that the library is of
     */
    public WorkqueueThread(Emulator<?> emulator, int tid, WorkSource source, ThreadPort port, int threadPort, UnidbgPointer start, int pthreadSize, long tsdOffset, int version) {
        super(tid, emulator.getReturnAddress());
        this.source = source;
        this.port = port;
        this.threadPort = threadPort;
        this.start = start;
        this.pthreadSize = pthreadSize;
        this.tsdOffset = tsdOffset;
        this.version = version;
        park(emulator);
    }

    public ThreadPort getPort() {
        return port;
    }

    /**
     * @return those that it is for, null for none
     */
    public ThreadEvents getEvents() {
        return events;
    }

    /**
     * @param flags  what start_wqthread is told
     * @param events those that it is for, null for blocks
     */
    public void setWork(int flags, ThreadEvents events) {
        this.flags = flags;
        this.events = events;
        this.stackTop = thread.peer - (events == null ? RED_ZONE : 0);
        this.eventCount = 0;
        if (events != null) {
            events.setThread(port);
            fetchEvents();
        }
    }

    /**
     * It is not for its events any more.
     */
    public void releaseEvents() {
        events.setThread(null);
        events = null;
    }

    private UnidbgPointer getEventList() {
        return thread.share(-MAX_EVENTS * EVENT_SIZE, 0);
    }

    /**
     * Puts the events on the stack, where its address tells which work loop they are of, and their messages below.
     */
    private void fetchEvents() {
        UnidbgPointer list = getEventList();
        UnidbgPointer top = list;
        if (events instanceof Workloop) {
            top = list.share(-8, 0);
            top.setLong(0, ((Workloop) events).getId());
        }
        MessageArea area = new MessageArea(top.peer - MESSAGE_AREA_SIZE, MESSAGE_AREA_SIZE, true);
        eventCount = events.getEvents(list, MAX_EVENTS, area);
        stackTop = top.peer - (MESSAGE_AREA_SIZE - area.getSize()) & -STACK_ALIGNMENT;
    }

    /**
     * The thread comes back to the kernel with changes of the events that it is for.
     *
     * @param changelist null for none
     * @return whether it has more of them to do, else it is for them no longer
     */
    public boolean continueWithEvents(Emulator<?> emulator, Pointer changelist, int nchanges) {
        int errors = events.change(changelist, nchanges, getEventList(), MAX_EVENTS);
        flags = events.getStartFlags() | WQ_FLAG_THREAD_REUSE; // by the events that it is about to get
        if (errors == 0) {
            fetchEvents();
        } else {
            eventCount = errors;
        }
        if (eventCount == 0) {
            releaseEvents();
            return false;
        }
        setWaiter(emulator, new StartWaiter());
        return true;
    }

    private void setRegisters(Emulator<?> emulator) {
        Backend backend = emulator.getBackend();
        backend.reg_write(Arm64Const.UC_ARM64_REG_X0, thread.peer);
        backend.reg_write(Arm64Const.UC_ARM64_REG_X1, threadPort);
        backend.reg_write(Arm64Const.UC_ARM64_REG_X2, stack.peer);
        backend.reg_write(Arm64Const.UC_ARM64_REG_X3, events == null ? 0 : getEventList().peer);
        backend.reg_write(Arm64Const.UC_ARM64_REG_X4, StartFlags.forVersion(flags, version));
        backend.reg_write(Arm64Const.UC_ARM64_REG_X5, eventCount);
        backend.reg_write(Arm64Const.UC_ARM64_REG_TPIDRRO_EL0, thread.peer + tsdOffset);
        backend.reg_write(Arm64Const.UC_ARM64_REG_X29, 0); // the first frame
        backend.reg_write(Arm64Const.UC_ARM64_REG_SP, stackTop);
        backend.reg_write(Arm64Const.UC_ARM64_REG_LR, until);
    }

    @Override
    protected Number runThread(AbstractEmulator<?> emulator) {
        setWaiter(emulator, null);
        int guardSize = emulator.getPageSize();
        MemoryBlock block = emulator.getMemory().malloc(guardSize + STACK_SIZE + pthreadSize, true);
        stack = block.getPointer().share(guardSize, 0);
        thread = stack.share(STACK_SIZE, 0);
        source.assignWork(this);
        setRegisters(emulator);
        return emulator.emulate(start.peer, until);
    }

    /**
     * The thread waits in the kernel for work.
     */
    public final void park(Emulator<?> emulator) {
        setWaiter(emulator, new ParkedWaiter());
    }

    /**
     * Has the thread run from its start.
     */
    private class StartWaiter extends AbstractWaiter {

        @Override
        public boolean canDispatch() {
            return true;
        }

        @Override
        public void onContinueRun(Emulator<?> emulator) {
            setRegisters(emulator);
            emulator.getBackend().reg_write(Arm64Const.UC_ARM64_REG_PC, start.peer);
        }
    }

    private class ParkedWaiter extends StartWaiter {

        @Override
        public boolean canDispatch() {
            return source.hasWorkFor(WorkqueueThread.this);
        }

        @Override
        public boolean mayDispatch() {
            return canDispatch();
        }

        @Override
        public void onContinueRun(Emulator<?> emulator) {
            source.assignWork(WorkqueueThread.this);
            flags |= WQ_FLAG_THREAD_REUSE;
            super.onContinueRun(emulator);
        }
    }

    @Override
    public boolean setErrno(Emulator<?> emulator, int errno) {
        return BsdThread.setErrno(emulator, thread.share(tsdOffset, 0), errno) || super.setErrno(emulator, errno);
    }

    @Override
    public String toThreadString() {
        return "WorkqueueThread tid=" + getId() + ", flags=0x" + Integer.toHexString(flags) + ", events=" + events + ", stack=" + thread;
    }
}
