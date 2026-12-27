package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.signal.SigAction;
import com.github.unidbg.linux.signal.Signals;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.signal.SigSet;
import com.github.unidbg.signal.SignalOps;
import com.github.unidbg.thread.Task;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;

/**
 * The children that the guest makes with vfork and fork. A child runs on the memory of its parent, which waits until the
 * child calls execve or _exit: so the thread runs the child first, and then the parent from its registers at the call. The
 * descriptors and the signal handlers are those of the child alone, and after fork the stack is too.
 */
final class ChildProcesses {

    private static final class Child {
        final int pid;
        final Task task;
        final long parentContext;
        final Map<Integer, AndroidFileIO> parentFiles;
        final Map<Integer, SigAction> parentActions;
        final SigSet parentMask;
        /**
         * What the parent has on its stack from its stack pointer, null for vfork.
         */
        final byte[] parentStack;

        Child(int pid, Task task, long parentContext, Map<Integer, AndroidFileIO> parentFiles, Map<Integer, SigAction> parentActions, SigSet parentMask, byte[] parentStack) {
            this.pid = pid;
            this.task = task;
            this.parentContext = parentContext;
            this.parentFiles = parentFiles;
            this.parentActions = parentActions;
            this.parentMask = parentMask;
            this.parentStack = parentStack;
        }
    }

    /**
     * The descriptors of the process that runs.
     */
    private final Map<Integer, AndroidFileIO> files;
    /**
     * The child that runs is the first, a child can have one too.
     */
    private final Deque<Child> running = new ArrayDeque<>();
    /**
     * The status of the children that nobody waited for yet, by their pid.
     */
    private final Map<Integer, Integer> exited = new LinkedHashMap<>();

    ChildProcesses(Map<Integer, AndroidFileIO> files) {
        this.files = files;
    }

    private static SignalOps getSignalOps(Emulator<?> emulator, Task task) {
        return emulator.getThreadDispatcher().getSignalOps(task);
    }

    private static byte[] getStack(Emulator<?> emulator) {
        UnidbgPointer sp = emulator.getContext().getStackPointer();
        long end = Memory.STACK_BASE;
        for (MemoryMap map : emulator.getMemory().getMemoryMap()) { // which the first stack is not in
            if (sp.peer >= map.base && sp.peer < map.base + map.size) {
                end = map.base + map.size;
            }
        }
        return sp.getByteArray(0, (int) (end - sp.peer));
    }

    /**
     * Goes on as the child.
     *
     * @param ownStack for fork, whose child returns from the function that makes the call
     */
    void start(Emulator<?> emulator, int pid, Signals signals, boolean ownStack) {
        Backend backend = emulator.getBackend();
        Task task = emulator.get(Task.TASK_KEY);
        long context = backend.context_alloc();
        backend.context_save(context);
        running.push(new Child(pid, task, context, new HashMap<>(files), signals.getActions(), getSignalOps(emulator, task).getSigMaskSet(), ownStack ? getStack(emulator) : null));
    }

    /**
     * @return whether the thread that runs is a child
     */
    boolean isChild(Emulator<?> emulator) {
        return !running.isEmpty() && running.element().task == emulator.get(Task.TASK_KEY);
    }

    boolean isRunning() {
        return !running.isEmpty();
    }

    /**
     * @return whether no parent has the file open
     */
    boolean isUnusedByParents(AndroidFileIO file) {
        return running.stream().noneMatch(child -> child.parentFiles.containsValue(file));
    }

    /**
     * Goes on as the parent, whose call returns the pid of the child.
     *
     * @param releaseFile gets the files that were open in the child, and may be so in the parent
     * @return the pid of the child
     */
    int exit(Emulator<?> emulator, int status, Signals signals, Consumer<AndroidFileIO> releaseFile) {
        Child child = running.pop();
        Set<AndroidFileIO> childFiles = new LinkedHashSet<>(files.values());
        files.clear();
        files.putAll(child.parentFiles);
        childFiles.forEach(releaseFile);
        signals.setActions(child.parentActions);
        getSignalOps(emulator, child.task).setSigMaskSet(child.parentMask);
        Backend backend = emulator.getBackend();
        backend.context_restore(child.parentContext);
        backend.context_free(child.parentContext);
        if (child.parentStack != null) {
            emulator.getContext().getStackPointer().write(child.parentStack);
        }
        exited.put(child.pid, status);
        return child.pid;
    }

    /**
     * @param pid that of a child, or 0 or less for any
     * @return the pid of a child that has ended, or 0 when there is none
     */
    int findExited(int pid) {
        if (pid > 0) {
            return exited.containsKey(pid) ? pid : 0;
        }
        return exited.isEmpty() ? 0 : exited.keySet().iterator().next();
    }

    int getStatus(int pid) {
        return exited.get(pid);
    }

    /**
     * @return the exit status of the child, which is gone then
     */
    int takeStatus(int pid) {
        return exited.remove(pid);
    }

}
