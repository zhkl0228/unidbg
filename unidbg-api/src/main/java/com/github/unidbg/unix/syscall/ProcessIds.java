package com.github.unidbg.unix.syscall;

import com.github.unidbg.Emulator;
import com.github.unidbg.unix.UnixEmulator;

import java.util.Map;

/**
 * The parent, the process group and the session of the process.
 */
public final class ProcessIds {

    private final int parent;
    private final int parentGroup;
    private final int parentSession;
    private int group;
    private int session;

    private ProcessIds(int parent, int parentGroup, int parentSession, int group, int session) {
        this.parent = parent;
        this.parentGroup = parentGroup;
        this.parentSession = parentSession;
        this.group = group;
        this.session = session;
    }

    /**
     * For a process in the group and the session of its parent.
     */
    public static ProcessIds createMember(int parent, int group, int session) {
        return new ProcessIds(parent, group, session, group, session);
    }

    /**
     * For a process that has a group and a session of its own.
     *
     * @param parent so has the parent
     */
    public static ProcessIds createLeader(int parent, int pid) {
        return new ProcessIds(parent, parent, parent, pid, pid);
    }

    public void addTo(Map<String, Syscall> calls) {
        calls.put("getppid", (emulator, arguments) -> parent);
        calls.put("getpgrp", (emulator, arguments) -> group);
        calls.put("getpgid", (emulator, arguments) -> get(emulator, arguments, group, parentGroup));
        calls.put("getsid", (emulator, arguments) -> get(emulator, arguments, session, parentSession));
        calls.put("setpgid", this::setGroup);
        calls.put("setsid", (emulator, arguments) -> createSession(emulator));
    }

    public static boolean isSelf(Emulator<?> emulator, int pid) {
        return pid == 0 || pid == emulator.getPid();
    }

    /**
     * @param own      the answer for this process
     * @param ofParent the one for its parent, the only other process that there is
     */
    private int get(Emulator<?> emulator, Arguments arguments, int own, int ofParent) {
        int pid = arguments.getInt(0);
        if (isSelf(emulator, pid)) {
            return own;
        }
        return pid == parent ? ofParent : -UnixEmulator.ESRCH;
    }

    public int getParent() {
        return parent;
    }

    public int getGroup() {
        return group;
    }

    public int getSession() {
        return session;
    }

    private int setGroup(Emulator<?> emulator, Arguments arguments) {
        int pid = emulator.getPid();
        int id = arguments.getInt(1);
        if (id < 0) {
            return -UnixEmulator.EINVAL;
        }
        if (!isSelf(emulator, arguments.getInt(0))) {
            return -UnixEmulator.ESRCH;
        }
        int newGroup = id == 0 ? pid : id;
        if (session == pid || newGroup != pid && newGroup != parentGroup) { // the leader of a session stays, and there is no other group
            return -UnixEmulator.EPERM;
        }
        group = newGroup;
        return 0;
    }

    private int createSession(Emulator<?> emulator) {
        int pid = emulator.getPid();
        if (group == pid) {
            return -UnixEmulator.EPERM;
        }
        group = pid;
        session = pid;
        return pid;
    }

}
