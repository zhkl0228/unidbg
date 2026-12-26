package com.github.unidbg.ios.mach;

import java.util.Collections;

/**
 * What the kernel tells about a right. Each uses up the send-once right that was given for it.
 */
final class Notification implements Mach {

    private static final int BODY_COUNT_SIZE = 4; // msgh_descriptor_count

    private Notification() {
    }

    /**
     * @return whether the process can receive from the port
     */
    private static boolean isReceived(MachPort port) {
        return port.isActive() && !port.isOutside();
    }

    private static void send(MachPort port, int id, byte[] body) {
        if (isReceived(port)) {
            port.send(new MachMessage(id, new PortRight(port, MACH_MSG_TYPE_MOVE_SEND_ONCE), body));
        }
    }

    private static void send(MachPort port, int id, int value) {
        send(port, id, MachMessage.putNdr(MachMessage.allocate(MachMessage.NDR_SIZE + 4)).putInt(value).array());
    }

    /**
     * The name with a request is not there any more.
     *
     * @param request null without one
     */
    static void sendPortDeleted(MachPort request, int name) {
        if (request != null) {
            send(request, MACH_NOTIFY_PORT_DELETED, name);
        }
    }

    static void sendSendPossible(MachPort request, int name) {
        send(request, MACH_NOTIFY_SEND_POSSIBLE, name);
    }

    static void sendPortDestroyed(MachPort request, PortRight receive) {
        if (!isReceived(request)) {
            receive.release();
            return;
        }
        byte[] body = MachMessage.allocate(BODY_COUNT_SIZE + MessageDescriptor.Right.SIZE).putInt(1).array();
        request.send(new MachMessage(MACH_NOTIFY_PORT_DESTROYED, true, new PortRight(request, MACH_MSG_TYPE_MOVE_SEND_ONCE), body,
                Collections.singletonList(new MessageDescriptor.Right(BODY_COUNT_SIZE, receive))));
    }

    static void sendNoSenders(MachPort request, int makeSendCount) {
        send(request, MACH_NOTIFY_NO_SENDERS, makeSendCount);
    }

    static void sendSendOnce(MachPort port) {
        send(port, MACH_NOTIFY_SEND_ONCE, new byte[0]);
    }

    static void sendDeadName(MachPort request, int name) {
        send(request, MACH_NOTIFY_DEAD_NAME, name);
    }
}
