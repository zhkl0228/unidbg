package com.github.unidbg.ios.mach;

/**
 * What a name of the process stands for. The receive right and the send rights of a port have the same name, a send-once
 * right has one of its own.
 */
final class PortEntry implements Mach {

    final int name;

    int type; // MACH_PORT_TYPE_*
    int references; // of the send right or of the dead name, 1 of a send-once right
    MachPort port;
    PortSet set;

    /**
     * The send-once right that gets the notification when the port dies, or when it can be sent to.
     */
    MachPort request;
    boolean sendPossible; // whether the request is for that
    boolean armed; // whether it is for the next time that there is room in the queue

    PortEntry(int name, int type) {
        this.name = name;
        this.type = type;
    }

    boolean has(int type) {
        return (this.type & type) != 0;
    }

    /**
     * @return how mach_port_names tells of the request
     */
    int getRequestType() {
        if (request == null) {
            return 0;
        }
        return sendPossible ? armed ? MACH_PORT_TYPE_SPREQUEST : MACH_PORT_TYPE_SPREQUEST | MACH_PORT_TYPE_SPREQUEST_DELAYED : MACH_PORT_TYPE_DNREQUEST;
    }

    MachPort cancelRequest() {
        MachPort request = this.request;
        this.request = null;
        return request;
    }

    /**
     * The port of the send or send-once right has died.
     */
    void die() {
        type = MACH_PORT_TYPE_DEAD_NAME;
        port = null;
        MachPort request = cancelRequest();
        if (request != null) {
            references++; // the notification has one
            Notification.sendDeadName(request, name);
        }
    }

    @Override
    public String toString() {
        return "PortEntry{name=0x" + Integer.toHexString(name) + ", type=0x" + Integer.toHexString(type) + ", references=" + references + ", port=" + port + ", set=" + set + '}';
    }
}
