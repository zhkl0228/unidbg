package com.github.unidbg.thread;

import com.github.unidbg.EndedCall;
import com.github.unidbg.memory.AddressSpaces;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * The process that Java works with, or a child that the guest has made with fork or vfork.
 */
public final class GuestProcess {

    private final int pid;

    GuestProcess(int pid, GuestProcess parent) {
        this.pid = pid;
        this.parent = parent;
    }

    public int getPid() {
        return pid;
    }

    GuestProcess parent;

    /**
     * @return null for the first process, and for one whose parent has ended
     */
    public GuestProcess getParent() {
        return parent;
    }

    final List<GuestProcess> children = new ArrayList<>();

    /**
     * @return those that nobody has waited for yet, also when they have ended
     */
    public List<GuestProcess> getChildren() {
        return new ArrayList<>(children);
    }

    /**
     * That of its parent for a child of vfork, null before the first fork.
     */
    AddressSpaces.AddressSpace memory;

    /**
     * The one that has had the memory first, of those that share it.
     */
    GuestProcess memoryOwner = this;

    /**
     * @return the same for processes that share their memory
     */
    public Object getMemoryOwner() {
        return memoryOwner;
    }

    /**
     * Gives the emulator back what the process has there, while it has what another one has.
     */
    Runnable state;

    /**
     * What it had to run when it was left for another process.
     */
    List<Task> tasks = Collections.emptyList();

    /**
     * What has ended the process, or for the first one the call that Java made last. Null for nothing.
     */
    EndedCall exit;

    private final List<Runnable> events = new ArrayList<>();

    /**
     * Has something happen to the process, like a signal that comes, before its threads go on.
     */
    public void post(Runnable event) {
        events.add(event);
    }

    boolean hasEvents() {
        return !events.isEmpty();
    }

    void runEvents() {
        List<Runnable> list = new ArrayList<>(events);
        events.clear();
        list.forEach(Runnable::run);
    }

    /**
     * Whether a thread can go on for something in the memory, which only tells while that is loaded.
     */
    boolean ready;

    /**
     * Has the thread of the parent go on that waits for the end of a child of vfork, null when none does.
     */
    Runnable onEnd;

    private boolean ended;
    int status; // what its main thread has ended with before, while others still run
    int signal;
    private int user;

    void end(int status, int signal) {
        this.ended = true;
        this.status = status;
        this.signal = signal;
        this.state = null;
        this.tasks = Collections.emptyList();
        this.events.clear();
        if (onEnd != null) {
            onEnd.run();
        }
    }

    /**
     * @param user the real one of the process, which its parent is told once it has ended
     */
    public void setUser(int user) {
        this.user = user;
    }

    public int getUser() {
        return user;
    }

    public boolean isEnded() {
        return ended;
    }

    /**
     * @return the exit status, 0 when a signal has ended it
     */
    public int getStatus() {
        return status;
    }

    /**
     * @return the signal that has ended it, 0 for none
     */
    public int getSignal() {
        return signal;
    }

    /**
     * @return what wait4 tells of how it has ended
     */
    public int getWaitStatus() {
        return signal == 0 ? status << 8 : signal;
    }

    int forks;

    /**
     * @return how many children it has made
     */
    public int getForks() {
        return forks;
    }

    @Override
    public String toString() {
        return "process " + pid;
    }

}
