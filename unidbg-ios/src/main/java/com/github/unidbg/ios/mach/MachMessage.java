package com.github.unidbg.ios.mach;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Collections;
import java.util.List;

/**
 * A message on its way: the rights and the memory that it carries belong to nobody until it is received.
 */
public final class MachMessage implements Mach {

    static final int HEADER_SIZE = 24;

    /**
     * What the trailer tells of a message from outside: KERNEL_SECURITY_TOKEN and KERNEL_AUDIT_TOKEN.
     */
    private static final int[] KERNEL_SENDER = {0, 1, 0, 0, 0, 0, 0, 0, 0, 0};

    static final int NDR_SIZE = 8;
    private static final int REPLY_ID_OFFSET = 100;

    final int id;
    final int reserved; // msgh_reserved, which becomes the port of the voucher later
    final boolean complex;
    final PortRight destination;
    final PortRight reply;
    final byte[] body; // behind the header
    final List<MessageDescriptor> descriptors;
    final int[] sender; // security_token_t and audit_token_t

    MachMessage(int id, int reserved, boolean complex, PortRight destination, PortRight reply, byte[] body, List<MessageDescriptor> descriptors, int[] sender) {
        this.id = id;
        this.reserved = reserved;
        this.complex = complex;
        this.destination = destination;
        this.reply = reply;
        this.body = body;
        this.descriptors = descriptors;
        this.sender = sender;
    }

    /**
     * A message of the kernel.
     */
    MachMessage(int id, PortRight destination, byte[] body) {
        this(id, false, destination, body, Collections.emptyList());
    }

    MachMessage(int id, boolean complex, PortRight destination, byte[] body, List<MessageDescriptor> descriptors) {
        this(id, 0, complex, destination, PortRight.NONE, body, descriptors, KERNEL_SENDER);
    }

    /**
     * What the kernel or a service answers. Only for a message with a port to reply to.
     */
    MachMessage createReply(boolean complex, byte[] body, List<MessageDescriptor> descriptors) {
        return new MachMessage(id + REPLY_ID_OFFSET, complex, reply, body, descriptors);
    }

    static ByteBuffer allocate(int size) {
        return ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
    }

    /**
     * NDR_record_t, which is before the arguments
     */
    static ByteBuffer putNdr(ByteBuffer buffer) {
        return buffer.putLong(1L << 32); // int_rep = NDR_INT_LITTLE_ENDIAN
    }

    int getSize() {
        return HEADER_SIZE + body.length;
    }

    /**
     * @return what is behind the header
     */
    public byte[] getBody() {
        return body;
    }

    /**
     * @return the port whose right a descriptor carries, null without one
     */
    public MachPort getPort(int index) {
        return ((MessageDescriptor.Right) descriptors.get(index)).getRight().port;
    }

    /**
     * Gives up the right to the port that it was for, whose name the receiver learns.
     */
    void releaseDestination() {
        if (destination.type == MACH_MSG_TYPE_MOVE_SEND_ONCE) {
            destination.port.sendOnceRights--; // it was used
        } else {
            destination.release();
        }
    }

    /**
     * Gives up what the message carries.
     */
    void releaseContents() {
        reply.release();
        releaseDescriptors();
    }

    void releaseDescriptors() {
        descriptors.forEach(MessageDescriptor::release);
    }

    /**
     * Nobody receives it.
     */
    void destroy() {
        destination.release();
        releaseContents();
    }

    @Override
    public String toString() {
        return "MachMessage{id=" + id + ", size=" + getSize() + ", complex=" + complex + ", destination=" + destination + ", reply=" + reply + ", descriptors=" + descriptors + '}';
    }
}
