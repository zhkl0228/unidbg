package com.github.unidbg.ios.mach;

/**
 * A right to a port that no name of the process stands for: one that a message carries, or that the kernel holds.
 */
public final class PortRight implements Mach {

    /**
     * What a message has without a right.
     */
    static final PortRight NONE = new PortRight(null, 0, MACH_PORT_NULL);

    final MachPort port; // null in place of a right
    final int type; // MACH_MSG_TYPE_MOVE_RECEIVE, MACH_MSG_TYPE_MOVE_SEND, MACH_MSG_TYPE_MOVE_SEND_ONCE
    final int name; // MACH_PORT_NULL or MACH_PORT_DEAD in place of a right

    private PortRight(MachPort port, int type, int name) {
        this.port = port;
        this.type = type;
        this.name = name;
    }

    PortRight(MachPort port, int type) {
        this(port, type, MACH_PORT_NULL);
    }

    /**
     * @param disposition how the process wanted to give the right
     */
    static PortRight createInvalid(int disposition, int name) {
        return new PortRight(null, toType(disposition), name);
    }

    boolean isValid() {
        return port != null;
    }

    /**
     * @param disposition how the process gives a right
     * @return the MACH_MSG_TYPE_MOVE_* of what the receiver gets
     */
    static int toType(int disposition) {
        switch (disposition) {
            case MACH_MSG_TYPE_COPY_SEND:
            case MACH_MSG_TYPE_MAKE_SEND:
                return MACH_MSG_TYPE_MOVE_SEND;
            case MACH_MSG_TYPE_MAKE_SEND_ONCE:
                return MACH_MSG_TYPE_MOVE_SEND_ONCE;
            default:
                return disposition;
        }
    }

    /**
     * Gives up the right.
     */
    void release() {
        if (port == null) {
            return;
        }
        switch (type) {
            case MACH_MSG_TYPE_MOVE_SEND:
                port.releaseSend();
                break;
            case MACH_MSG_TYPE_MOVE_SEND_ONCE:
                port.releaseSendOnce();
                break;
            case MACH_MSG_TYPE_MOVE_RECEIVE:
                port.destroy();
                break;
            default:
                throw new IllegalStateException("type=" + type);
        }
    }

    @Override
    public String toString() {
        return port == null ? "0x" + Integer.toHexString(name) : port + " type=" + type;
    }
}
