package com.github.unidbg.thread;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.EndedCall;
import com.github.unidbg.memory.AddressSpaces;
import com.github.unidbg.spi.AbstractLoader;
import com.github.unidbg.unix.UnixSyscallHandler;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.management.ManagementFactory;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/**
 * The processes of the guest: the one that Java works with, and those that come from fork and vfork. One is current at a time: the
 * emulator, its memory and its system calls have what belongs to that one, and get what belongs to another one when it is its turn.
 */
public final class GuestProcesses {

    private static final Logger log = LoggerFactory.getLogger(GuestProcesses.class);

    private static final int INIT_PID = 1; // of init or launchd, which the guest is not

    private final AbstractEmulator<?> emulator;
    private final UniThreadDispatcher dispatcher;
    private final GuestProcess first;
    private final List<GuestProcess> processes = new ArrayList<>();
    private GuestProcess current;
    private AddressSpaces memory; // null before the first fork

    GuestProcesses(AbstractEmulator<?> emulator, UniThreadDispatcher dispatcher) {
        this.emulator = emulator;
        this.dispatcher = dispatcher;
        String name = ManagementFactory.getRuntimeMXBean().getName();
        int pid = Integer.parseInt(name.split("@")[0]) & 0x7fff;
        this.first = new GuestProcess(pid > INIT_PID ? pid : pid + 1000, null); // Java itself often is the first process of a container
        this.current = first;
        processes.add(first);
    }

    /**
     * @return the process that runs, or that what is asked for is about
     */
    public GuestProcess getCurrent() {
        return current;
    }

    /**
     * @return whether the current process is one that the guest has made
     */
    public boolean isChild() {
        return !isFirst(current);
    }

    /**
     * @return whether it is the one that Java works with
     */
    public boolean isFirst(GuestProcess process) {
        return process == first;
    }

    /**
     * @return whether no other process runs
     */
    boolean isAlone() {
        return processes.size() == 1 || processes.stream().filter(process -> !process.isEnded()).count() == 1;
    }

    /**
     * @return also one that has ended, until its parent has waited for it. Null without one
     */
    public GuestProcess find(int pid) {
        return processes.stream().filter(process -> process.getPid() == pid).findFirst().orElse(null);
    }

    /**
     * @return all of them, also those that have ended and that nobody has waited for
     */
    public List<GuestProcess> getAll() {
        return new ArrayList<>(processes);
    }

    /**
     * @return those that have not ended, the first one first
     */
    public List<GuestProcess> getRunning() {
        return processes.stream().filter(process -> !process.isEnded()).collect(Collectors.toList());
    }

    /**
     * @return what the processes have to run that are not current
     */
    public List<Task> getOtherTasks() {
        if (processes.size() == 1) {
            return Collections.emptyList();
        }
        return processes.stream().filter(process -> process != current).flatMap(process -> process.tasks.stream()).collect(Collectors.toList());
    }

    private UnixSyscallHandler<?> getHandler() {
        return (UnixSyscallHandler<?>) emulator.getSyscallHandler();
    }

    /**
     * Makes a child that has what the current process has, which is its parent and stays current.
     *
     * @param onStarted gets the child while that is current
     */
    void start(int pid, boolean sharesMemory, Consumer<GuestProcess> onStarted) {
        GuestProcess parent = current, child = new GuestProcess(pid, parent);
        if (memory == null) {
            memory = new AddressSpaces(emulator.getBackend(), emulator.getPageSize(), (AbstractLoader<?>) emulator.getMemory(),
                    getHandler().getSharedMappings());
            parent.memory = memory.getLoaded();
        }
        child.memory = sharesMemory ? parent.memory : memory.copy();
        child.memoryOwner = sharesMemory ? parent.memoryOwner : child;
        parent.state = save();
        if (!sharesMemory) {
            memory.leave(parent.memory);
        }
        current = child;
        if (!sharesMemory) {
            memory.onCopied();
        }
        parent.children.add(child);
        parent.forks++;
        processes.add(child);
        getHandler().onForked(emulator, parent, child);
        onStarted.accept(child);
        enter(parent);
        log.debug("{} has made {}, sharesMemory={}", parent, child, sharesMemory);
    }

    private Runnable save() {
        Runnable tasks = dispatcher.saveProcess();
        Runnable system = getHandler().saveProcess(current);
        current.tasks = dispatcher.getTaskList();
        return () -> {
            tasks.run();
            system.run();
        };
    }

    /**
     * Makes a process current. The backend may still have the memory of another one, until {@link #loadMemory()}.
     */
    void enter(GuestProcess next) {
        GuestProcess last = current;
        if (next == last) {
            return;
        }
        if (!last.isEnded()) {
            last.state = save();
        }
        if (last.memory != next.memory) {
            memory.leave(last.memory);
        }
        current = next;
        next.state.run();
        if (last.memory != next.memory) {
            memory.enter(next.memory);
        }
    }

    /**
     * Has the backend have the memory of the current process.
     */
    void loadMemory() {
        if (memory != null) {
            memory.load(current.memory);
        }
    }

    /**
     * Has a process be current for a question to it, which must not be about what is in its memory.
     */
    public <V> V ask(GuestProcess process, Supplier<V> question) {
        GuestProcess asking = current;
        enter(process);
        try {
            return question.get();
        } finally {
            enter(asking);
        }
    }

    /**
     * Call before the current process unmaps memory, or makes some writable.
     */
    public void beforeChange(long from, long to) {
        if (memory != null) {
            memory.beforeChange(from, to);
        }
    }

    /**
     * Writes to the memory of a process that is not loaded.
     */
    public void writeMemory(GuestProcess process, long address, byte[] data) {
        if (memory.getLoaded() == process.memory) {
            emulator.getBackend().mem_write(address, data);
        } else {
            memory.write(process.memory, address, data);
        }
    }

    /**
     * Has the current process, a child, be gone. Another one has to be entered then.
     */
    void end() {
        GuestProcess child = current;
        EndedCall exit = child.exit;
        int signal = child.signal != 0 ? child.signal : exit.getCause() == null ? 0 : getHandler().getSignal(emulator, exit.getCause());
        boolean ownMemory = processes.stream().noneMatch(process -> process != child && !process.isEnded() && process.memory == child.memory);
        if (ownMemory) {
            loadMemory(); // of which the files that are mapped shared get what is new
            getHandler().getSharedMappings().close();
            memory.remove(child.memory);
        }
        getHandler().onProcessEnd(emulator, child);
        child.end(signal == 0 ? exit.intValue() & 0xff : 0, signal);
        for (GuestProcess orphan : child.getChildren()) {
            orphan.parent = null;
            if (orphan.isEnded()) {
                processes.remove(orphan);
            }
        }
        child.children.clear();
        GuestProcess parent = child.parent;
        if (parent == null) {
            processes.remove(child);
        } else {
            parent.post(() -> getHandler().onChildEnded(emulator, child));
        }
        log.debug("{} has ended, status={}, signal={}, exit={}", child, child.getStatus(), signal, exit.getCause() == null ? null : exit.getCause().toString());
    }

    /**
     * Ends all but the first one, for the emulator to be closed.
     */
    public void close() {
        for (GuestProcess process : getRunning()) {
            if (process != first) {
                enter(process);
                process.exit = EndedCall.exited(0);
                end();
            }
        }
        enter(first);
        loadMemory();
    }

    /**
     * The current process has waited for a child of it that has ended.
     */
    public void remove(GuestProcess child) {
        current.children.remove(child);
        processes.remove(child);
    }

}
