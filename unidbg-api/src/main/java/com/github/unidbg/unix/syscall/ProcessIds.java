package com.github.unidbg.unix.syscall;

import com.github.unidbg.Emulator;
import com.github.unidbg.thread.GuestProcess;
import com.github.unidbg.thread.GuestProcesses;
import com.github.unidbg.unix.UnixEmulator;

import java.util.Map;
import java.util.WeakHashMap;
import java.util.function.Predicate;

/**
 * The parents, the process groups and the sessions of the processes.
 */
public final class ProcessIds {

    private static final int INIT = 1; // that of init or launchd, which gets a process whose parent has ended

    /**
     * The group and the session of a process.
     */
    private static final class Membership {
        private int group, session;

        private Membership(int group, int session) {
            this.group = group;
            this.session = session;
        }
    }

    private final int parent; // which has started the first process, and is not of the guest
    private final Membership ofParent, ofFirst;
    private final Map<GuestProcess, Membership> ofChildren = new WeakHashMap<>();

    private ProcessIds(int parent, Membership ofParent, Membership ofFirst) {
        this.parent = parent;
        this.ofParent = ofParent;
        this.ofFirst = ofFirst;
    }

    /**
     * For a process in the group and the session of its parent.
     */
    public static ProcessIds createMember(int parent, int group, int session) {
        return new ProcessIds(parent, new Membership(group, session), new Membership(group, session));
    }

    /**
     * For a process that has a group and a session of its own.
     *
     * @param parent so has the parent
     */
    public static ProcessIds createLeader(int parent, int pid) {
        return new ProcessIds(parent, new Membership(parent, parent), new Membership(pid, pid));
    }

    public void addTo(Map<String, Syscall> calls) {
        calls.put("getppid", (emulator, arguments) -> getParent(emulator));
        calls.put("getpgrp", (emulator, arguments) -> getGroup(emulator));
        calls.put("getpgid", (emulator, arguments) -> {
            Membership membership = find(emulator, arguments.getInt(0));
            return membership == null ? -UnixEmulator.ESRCH : membership.group;
        });
        calls.put("getsid", (emulator, arguments) -> {
            Membership membership = find(emulator, arguments.getInt(0));
            return membership == null ? -UnixEmulator.ESRCH : membership.session;
        });
        calls.put("setpgid", this::setGroup);
        calls.put("setsid", (emulator, arguments) -> createSession(emulator));
    }

    public static boolean isSelf(Emulator<?> emulator, int pid) {
        return pid == 0 || pid == emulator.getPid();
    }

    /**
     * Has a child be in the group and the session of its parent.
     */
    public void addChild(GuestProcess process, GuestProcess child) {
        Membership membership = get(process);
        ofChildren.put(child, new Membership(membership.group, membership.session));
    }

    private Membership get(GuestProcess process) {
        return ofChildren.getOrDefault(process, ofFirst);
    }

    private static GuestProcesses getProcesses(Emulator<?> emulator) {
        return emulator.getThreadDispatcher().getProcesses();
    }

    private Membership getCurrent(Emulator<?> emulator) {
        return get(getProcesses(emulator).getCurrent());
    }

    /**
     * @return null when there is no such process
     */
    private Membership find(Emulator<?> emulator, int pid) {
        GuestProcess process = pid == 0 ? getProcesses(emulator).getCurrent() : getProcesses(emulator).find(pid);
        return process != null ? get(process) : pid == parent ? ofParent : null;
    }

    /**
     * @return whether it is the one that has started the first process, which is none of the guest
     */
    public boolean isStarter(int pid) {
        return pid == parent;
    }

    /**
     * @return that of the current process
     */
    public int getParent(Emulator<?> emulator) {
        GuestProcesses processes = getProcesses(emulator);
        return getParent(processes, processes.getCurrent());
    }

    public int getParent(GuestProcesses processes, GuestProcess process) {
        return process.getParent() != null ? process.getParent().getPid() : processes.isFirst(process) ? parent : INIT;
    }

    /**
     * @param pid as wait4 and kill take it: 0 for the group of the current process, -1 for all of them, and less for a group
     */
    public Predicate<GuestProcess> select(Emulator<?> emulator, int pid) {
        return pid > 0 ? process -> process.getPid() == pid : pid == -1 ? process -> true : isInGroup(pid == 0 ? getGroup(emulator) : -pid);
    }

    public Predicate<GuestProcess> isInGroup(int group) {
        return process -> getGroup(process) == group;
    }

    public int getGroup(GuestProcess process) {
        return get(process).group;
    }

    public int getGroup(Emulator<?> emulator) {
        return getCurrent(emulator).group;
    }

    public int getSession(Emulator<?> emulator) {
        return getCurrent(emulator).session;
    }

    private int setGroup(Emulator<?> emulator, Arguments arguments) {
        GuestProcesses processes = getProcesses(emulator);
        GuestProcess current = processes.getCurrent(), process = arguments.getInt(0) == 0 ? current : processes.find(arguments.getInt(0));
        int id = arguments.getInt(1);
        if (id < 0) {
            return -UnixEmulator.EINVAL;
        }
        if (process != current && !current.getChildren().contains(process)) {
            return -UnixEmulator.ESRCH;
        }
        Membership membership = get(process);
        int pid = process.getPid(), group = id == 0 ? pid : id;
        if (membership.session == pid || membership.session != get(current).session || group != pid && !isGroup(processes, group, membership.session)) {
            return -UnixEmulator.EPERM; // the leader of a session stays, and a group is of one session
        }
        membership.group = group;
        return 0;
    }

    private boolean isGroup(GuestProcesses processes, int group, int session) {
        return ofParent.group == group && ofParent.session == session ||
                processes.getAll().stream().map(this::get).anyMatch(membership -> membership.group == group && membership.session == session);
    }

    private int createSession(Emulator<?> emulator) {
        int pid = emulator.getPid();
        if (getProcesses(emulator).getAll().stream().anyMatch(process -> get(process).group == pid)) {
            return -UnixEmulator.EPERM;
        }
        Membership membership = getCurrent(emulator);
        membership.group = pid;
        membership.session = pid;
        return pid;
    }

}
