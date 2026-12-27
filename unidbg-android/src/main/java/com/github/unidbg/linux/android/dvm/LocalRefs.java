package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.Emulator;
import com.github.unidbg.linux.android.dvm.BaseVM.ObjRef;
import com.github.unidbg.thread.Task;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

/**
 * The local references and the pending exception, which each thread has for itself.
 * <p>
 * The references a native method gets end when it returns, those after PushLocalFrame with PopLocalFrame, and those of a
 * thread that native code started when it detaches. An object has one number for all its references, see
 * {@link IndirectRef}, so a frame counts how many it handed out. By that number any thread finds the object, where a
 * device knows the references of the running thread only.
 */
final class LocalRefs {

    private static class Frame {
        /** The entry numbers of the objects, with the number of references to each. */
        final Map<Integer, Integer> counts = new HashMap<>();
        /** Objects without a reference left, whose elements or characters native code has not released. */
        final List<DvmObject<?>> unreleased = new ArrayList<>();
        final List<Integer> arguments = new ArrayList<>();
    }

    private static class JniThread {
        /**
         * The first frame has the references Java adds between the calls, which native code cannot delete. The second is
         * that of code outside a native method: a function Java calls by its address, or a thread native code started.
         */
        static final int FIRST_FRAMES = 2;
        final Deque<Frame> frames = new ArrayDeque<>();
        DvmObject<?> throwable;
        String name; // null for one that is not attached
        JniThread() {
            pushFirstFrames();
        }
        void pushFirstFrames() {
            for (int i = 0; i < FIRST_FRAMES; i++) {
                frames.push(new Frame());
            }
        }
    }

    private final Emulator<?> emulator;
    private final Map<Integer, ObjRef> globalObjectMap;

    private final Map<Integer, ObjRef> objects = new HashMap<>();
    private final Map<Integer, DvmObject<?>> arguments = new HashMap<>();

    private final JniThread mainThread = new JniThread();
    private final Map<Task, JniThread> threads = new HashMap<>();

    LocalRefs(Emulator<?> emulator, Map<Integer, ObjRef> globalObjectMap) {
        this.emulator = emulator;
        this.globalObjectMap = globalObjectMap;
        mainThread.name = "main";
    }

    private JniThread currentThread() {
        Task task = emulator.get(Task.TASK_KEY);
        return task == null || task.isMainThread() ? mainThread : threads.computeIfAbsent(task, key -> new JniThread());
    }

    /**
     * No task runs between the calls, nor when Java adds the arguments of a native method, which has its frame by then.
     */
    private Frame frameToAdd() {
        Deque<Frame> frames = currentThread().frames;
        boolean betweenCalls = emulator.get(Task.TASK_KEY) == null && frames.size() == JniThread.FIRST_FRAMES;
        return betweenCalls ? frames.getLast() : frames.element();
    }

    DvmObject<?> getThrowable() {
        return currentThread().throwable;
    }

    void setThrowable(DvmObject<?> throwable) {
        currentThread().throwable = throwable;
    }

    ObjRef get(int entry) {
        return objects.get(entry);
    }

    int size() {
        return objects.size();
    }

    void add(DvmObject<?> object) {
        int entry = object.getRefEntry();
        ObjRef ref = objects.get(entry);
        if (ref == null) {
            objects.put(entry, new ObjRef(object, false));
        } else {
            ref.refCount++;
        }
        frameToAdd().counts.merge(entry, 1, Integer::sum);
    }

    /**
     * Nothing happens when the reference is not one of the current frame, as on a device.
     */
    void delete(int ref) {
        Frame frame = currentThread().frames.element();
        int entry = IndirectRef.getEntry(ref);
        Integer count = frame.counts.get(entry);
        if (IndirectRef.getKind(ref) != IndirectRef.LOCAL || count == null) {
            return;
        }
        if (count == 1) {
            frame.counts.remove(entry);
        } else {
            frame.counts.put(entry, count - 1);
        }
        DvmObject<?> object = remove(entry, 1);
        if (object != null && object.hasMemoryBlock()) {
            frame.unreleased.add(object); // the memory is there until it is released
        }
    }

    /**
     * @return the object when no thread has a local reference to it any more, else null.
     */
    private DvmObject<?> remove(int entry, int count) {
        ObjRef ref = objects.get(entry);
        ref.refCount -= count;
        if (ref.refCount > 0) {
            return null;
        }
        objects.remove(entry);
        return ref.obj;
    }

    /**
     * Free the memory of an object that no reference holds any more.
     */
    void free(DvmObject<?> object) {
        int entry = object.getRefEntry();
        if (isOfAnother(objects.get(entry), object) && isOfAnother(globalObjectMap.get(entry), object)) {
            object.onDeleteRef();
        }
    }

    private static boolean isOfAnother(ObjRef ref, DvmObject<?> object) {
        return ref == null || ref.obj != object;
    }

    /**
     * @param address of the reference to an object argument on the stack, which native code cannot delete.
     */
    void addArgument(int address, DvmObject<?> object) {
        arguments.put(address, object);
        currentThread().frames.element().arguments.add(address);
    }

    DvmObject<?> getArgument(int address) {
        return arguments.get(address);
    }

    void pushFrame() {
        currentThread().frames.push(new Frame());
    }

    void popFrame() {
        end(currentThread().frames.pop());
    }

    private void end(Frame frame) {
        for (Map.Entry<Integer, Integer> entry : frame.counts.entrySet()) {
            DvmObject<?> object = remove(entry.getKey(), entry.getValue());
            if (object != null) {
                free(object);
            }
        }
        for (DvmObject<?> object : frame.unreleased) {
            free(object);
        }
        for (Integer address : frame.arguments) {
            arguments.remove(address);
        }
    }

    private void end(JniThread thread, int frames) {
        while (thread.frames.size() > frames) {
            end(thread.frames.pop());
        }
        DvmObject<?> throwable = thread.throwable;
        if (throwable != null) {
            thread.throwable = null;
            free(throwable);
        }
    }

    /**
     * Call a native method: its references end when it returns, and with the outermost one those Java added to pass.
     */
    <V> V call(Supplier<V> method) {
        return emulator.callGuest(() -> callWithFrame(method));
    }

    private <V> V callWithFrame(Supplier<V> method) {
        JniThread thread = currentThread();
        int frames = thread.frames.size();
        boolean outermost = emulator.get(Task.TASK_KEY) == null;
        thread.frames.push(new Frame());
        try {
            return method.get();
        } finally {
            if (outermost) {
                end(thread, 0);
                thread.pushFirstFrames();
            } else {
                end(thread, frames);
            }
        }
    }

    /**
     * @return whether it is a thread of the VM. One that native code started has to attach before.
     */
    boolean isAttached() {
        Task task = emulator.get(Task.TASK_KEY);
        JniThread thread = task == null || task.isMainThread() ? mainThread : threads.get(task);
        return thread != null && thread.name != null;
    }

    private int threadNumber;

    /**
     * @param name the one that Java knows it by, null for the next number
     * @return its name
     */
    String attachCurrentThread(String name) {
        JniThread thread = currentThread();
        thread.name = name == null ? "Thread-" + ++threadNumber : name;
        return thread.name;
    }

    /**
     * The main thread stays attached: a device refuses to detach a thread that runs Java code.
     *
     * @return whether it is another one
     */
    boolean detachCurrentThread() {
        JniThread thread = threads.remove(emulator.<Task>get(Task.TASK_KEY));
        if (thread == null) {
            return false;
        }
        end(thread, 0);
        return true;
    }

    /**
     * @param id of the thread, that of the process for the main thread
     * @return the name that Java knows it by, null for one that is not attached
     */
    String getThreadName(int id) {
        if (id == emulator.getPid()) {
            return mainThread.name;
        }
        for (Map.Entry<Task, JniThread> entry : threads.entrySet()) {
            if (entry.getKey().getId() == id) {
                return entry.getValue().name;
            }
        }
        return null;
    }

}
