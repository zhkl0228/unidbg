package com.github.unidbg.ios.mach;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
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
    static final int[] KERNEL_SENDER = {0, 1, 0, 0, 0, 0, 0, 0, 0, 0};

    static final int COUNT_SIZE = 4; // msgh_descriptor_count
    static final int NDR_SIZE = 8;
    private static final int REPLY_ID_OFFSET = 100;

    final int id;
    final int reserved; // msgh_reserved, which is the name of the voucher later: what it holds without one goes through
    final boolean complex;
    final PortRight destination;
    final PortRight reply;
    final PortRight voucher; // has the type 0 in a message without a voucher
    final byte[] body; // behind the header
    final List<MessageDescriptor> descriptors;
    final int[] sender; // security_token_t and audit_token_t
    byte[] auxiliary = {}; // what goes beside it: mach_msg_aux_header_t and the activity of the sender

    MachMessage(int id, int reserved, boolean complex, PortRight destination, PortRight reply, PortRight voucher, byte[] body, List<MessageDescriptor> descriptors, int[] sender) {
        this.id = id;
        this.reserved = reserved;
        this.complex = complex;
        this.destination = destination;
        this.reply = reply;
        this.voucher = voucher;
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
        this(id, 0, complex, destination, PortRight.NONE, PortRight.NONE, body, descriptors, KERNEL_SENDER);
    }

    /**
     * What the kernel or a service answers. Only for a message with a port to reply to.
     */
    MachMessage createReply(boolean complex, byte[] body, List<MessageDescriptor> descriptors) {
        return new MachMessage(id + REPLY_ID_OFFSET, complex, reply, body, descriptors);
    }

    /**
     * The reply of a mig routine that has no descriptors.
     *
     * @param result a KERN_*
     */
    MachMessage createReply(int result, int... values) {
        ByteBuffer body = putNdr(allocate(NDR_SIZE + 4 + values.length * 4)).putInt(result);
        Arrays.stream(values).forEach(body::putInt);
        return createReply(false, body.array(), Collections.emptyList());
    }

    /**
     * The reply of a mig routine that gives memory.
     *
     * @param values the sizes of the memory, and what else there is
     */
    MachMessage createReply(byte[][] contents, int... values) {
        ByteBuffer body = allocate(COUNT_SIZE + contents.length * MessageDescriptor.Memory.SIZE + NDR_SIZE + values.length * 4);
        body.putInt(contents.length);
        List<MessageDescriptor> descriptors = new ArrayList<>();
        for (byte[] content : contents) {
            descriptors.add(new MessageDescriptor.Memory(COUNT_SIZE + descriptors.size() * MessageDescriptor.Memory.SIZE, content, MACH_MSG_VIRTUAL_COPY));
        }
        body.position(COUNT_SIZE + contents.length * MessageDescriptor.Memory.SIZE);
        putNdr(body);
        Arrays.stream(values).forEach(body::putInt);
        return createReply(true, body.array(), descriptors);
    }

    /**
     * The reply of a mig routine that gives a right.
     */
    MachMessage createReply(PortRight right, int... values) {
        return createReply(new PortRight[]{right}, values);
    }

    /**
     * The reply of a mig routine that gives rights, each with a descriptor of its own.
     */
    MachMessage createReply(PortRight[] rights, int... values) {
        int size = COUNT_SIZE + rights.length * MessageDescriptor.Right.SIZE;
        ByteBuffer body = allocate(size + (values.length == 0 ? 0 : NDR_SIZE + values.length * 4));
        body.putInt(rights.length);
        body.position(size);
        if (values.length > 0) {
            putNdr(body);
            Arrays.stream(values).forEach(body::putInt);
        }
        List<MessageDescriptor> descriptors = new ArrayList<>();
        for (PortRight right : rights) {
            descriptors.add(new MessageDescriptor.Right(COUNT_SIZE + descriptors.size() * MessageDescriptor.Right.SIZE, right));
        }
        return createReply(true, body.array(), descriptors);
    }

    /**
     * The reply of a mig routine that gives an array of send rights.
     */
    MachMessage createArrayReply(PortRight[] rights) {
        ByteBuffer body = allocate(COUNT_SIZE + MessageDescriptor.Rights.SIZE + NDR_SIZE + 4);
        body.putInt(1);
        body.position(COUNT_SIZE + MessageDescriptor.Rights.SIZE);
        putNdr(body).putInt(rights.length);
        return createReply(true, body.array(), Collections.singletonList(new MessageDescriptor.Rights(COUNT_SIZE, MACH_MSG_TYPE_MOVE_SEND, Arrays.asList(rights))));
    }

    /**
     * @return an argument of a mig routine: those that are neither rights nor memory count, and one of 64 bits takes two
     */
    int getArgument(int index) {
        return getArguments().getInt(index * 4);
    }

    /**
     * @return the arguments of a mig routine that are neither rights nor memory, one behind the other
     */
    ByteBuffer getArguments() {
        ByteBuffer arguments = getContent();
        arguments.position(Math.min(NDR_SIZE, arguments.limit())); // without any there is no NDR either
        return arguments.slice().order(ByteOrder.LITTLE_ENDIAN);
    }

    /**
     * @return the body without the descriptors
     */
    ByteBuffer getContent() {
        ByteBuffer content = ByteBuffer.wrap(body);
        content.position(complex ? COUNT_SIZE + descriptors.stream().mapToInt(MessageDescriptor::getSize).sum() : 0);
        return content.slice().order(ByteOrder.LITTLE_ENDIAN);
    }

    /**
     * Reads a c_string[*:n], which has its offset and its size before it.
     */
    static String readString(ByteBuffer arguments) {
        arguments.getInt();
        byte[] text = new byte[arguments.getInt()];
        arguments.get(text);
        arguments.position((arguments.position() + 3) & -4);
        return new String(text, 0, text.length - 1, StandardCharsets.UTF_8);
    }

    /**
     * Reads a c_string[n], which always has that size.
     */
    static String readString(ByteBuffer arguments, int size) {
        byte[] text = new byte[size];
        arguments.get(text);
        int length = 0;
        while (text[length] != 0) {
            length++;
        }
        return new String(text, 0, length, StandardCharsets.UTF_8);
    }

    /**
     * @return the memory of a descriptor
     */
    byte[] getMemory(int index) {
        return ((MessageDescriptor.Memory) descriptors.get(index)).getData();
    }

    /**
     * @return the text in the memory of a descriptor
     */
    String getString(int index) {
        return new String(getMemory(index), StandardCharsets.UTF_8);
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
     * @return those of a descriptor with an array of them
     */
    List<PortRight> getRights(int index) {
        return ((MessageDescriptor.Rights) descriptors.get(index)).getRights();
    }

    PortRight getRight(int index) {
        return ((MessageDescriptor.Right) descriptors.get(index)).getRight();
    }

    /**
     * @return the port whose right a descriptor carries, null without one
     */
    public MachPort getPort(int index) {
        return getRight(index).port;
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
        voucher.release();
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
