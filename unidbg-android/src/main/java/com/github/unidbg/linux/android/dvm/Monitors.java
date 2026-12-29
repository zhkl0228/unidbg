package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.Emulator;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.thread.Task;
import com.github.unidbg.thread.ThreadContextSwitchException;
import com.github.unidbg.thread.Waiter;
import com.github.unidbg.unix.thread.CallWaiter;

import java.util.IdentityHashMap;
import java.util.Map;

/**
 * The monitors of objects that native code has entered.
 */
final class Monitors {

    private static final class Monitor {
        final int owner; // the id of the thread
        int count = 1;
        Monitor(int owner) {
            this.owner = owner;
        }
    }

    private final class MonitorWaiter extends CallWaiter {
        private final Object object;
        private final int thread;
        MonitorWaiter(Object object, int thread) {
            this.object = object;
            this.thread = thread;
        }
        @Override
        public boolean mayDispatch() {
            return canDispatch();
        }
        @Override
        public boolean canDispatch() {
            return !monitors.containsKey(object);
        }
        @Override
        protected int getResult() {
            monitors.put(object, new Monitor(thread));
            return VM.JNI_OK;
        }
    }

    private final Emulator<?> emulator;
    private final Map<Object, Monitor> monitors = new IdentityHashMap<>();

    Monitors(Emulator<?> emulator) {
        this.emulator = emulator;
    }

    int enter(Object object) {
        int thread = AndroidSyscallHandler.getCurrentThreadId(emulator);
        Monitor monitor = monitors.get(object);
        if (monitor == null) {
            monitors.put(object, new Monitor(thread));
        } else if (monitor.owner == thread) {
            monitor.count++;
        } else {
            return AndroidSyscallHandler.waitFor(emulator, new MonitorWaiter(object, thread));
        }
        return VM.JNI_OK;
    }

    /**
     * @return whether the thread had entered it
     */
    boolean exit(Object object) {
        Monitor monitor = monitors.get(object);
        if (monitor == null || monitor.owner != AndroidSyscallHandler.getCurrentThreadId(emulator)) {
            return false;
        }
        if (--monitor.count == 0) {
            monitors.remove(object);
            if (isWaitedFor(object)) { // else a thread that enters it again and again would keep the others out
                throw new ThreadContextSwitchException().setReturnValue(VM.JNI_OK);
            }
        }
        return true;
    }

    private boolean isWaitedFor(Object object) {
        for (Task task : emulator.getThreadDispatcher().getTaskList()) {
            Waiter waiter = task.getWaiter();
            if (waiter instanceof MonitorWaiter && ((MonitorWaiter) waiter).object == object) {
                return true;
            }
        }
        return false;
    }

    /**
     * Exits those of a thread that detaches.
     */
    void exitAll() {
        int thread = AndroidSyscallHandler.getCurrentThreadId(emulator);
        monitors.values().removeIf(monitor -> monitor.owner == thread);
    }

}
