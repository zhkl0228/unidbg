package com.github.unidbg.ios.mach;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Ports that the process receives from at once.
 */
public final class PortSet implements MessageSource {

    private boolean active = true;
    private final Set<MachPort> members = new LinkedHashSet<>();
    private final Deque<MachPort> pending = new ArrayDeque<>(); // those that got a message, the one whose turn it is first

    @Override
    public boolean isActive() {
        return active;
    }

    Set<MachPort> getMembers() {
        return members;
    }

    boolean contains(MachPort port) {
        return members.contains(port);
    }

    void add(MachPort port) {
        members.add(port);
        port.getSets().add(this);
        if (port.hasMessage()) {
            onMessage(port);
        }
    }

    /**
     * Forgets a member, which has to forget the set itself.
     */
    void remove(MachPort port) {
        members.remove(port);
        pending.remove(port);
    }

    void onMessage(MachPort port) {
        if (!pending.contains(port)) {
            pending.add(port);
        }
    }

    @Override
    public boolean hasMessage() {
        members.forEach(MachPort::refresh);
        while (!pending.isEmpty() && !pending.element().hasMessage()) {
            pending.remove();
        }
        return !pending.isEmpty();
    }

    @Override
    public MachPort select() {
        MachPort port = pending.remove();
        pending.add(port);
        return port;
    }

    void destroy() {
        active = false;
        members.forEach(port -> port.getSets().remove(this));
        members.clear();
        pending.clear();
    }

    @Override
    public String toString() {
        return "PortSet" + members;
    }
}
