package com.github.unidbg.ios.mach;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.utils.Inspector;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Sends the messages of the process, and receives those for it. What is sent to the kernel or to a service is answered at
 * once.
 */
public final class MachMessenger implements Mach {

    private static final Logger log = LoggerFactory.getLogger(MachMessenger.class);

    /**
     * The kernel and the services.
     */
    public interface Server {
        /**
         * @param message the header with the request, which the reply takes the place of
         * @param request has the rights that came with it, which stay with the server
         * @return MACH_MSG_SUCCESS, or what the call of the guest returns in place of a reply
         */
        int handle(UnidbgPointer message, MachMessage request);
    }

    /**
     * Where the header has its fields: msgh_bits, msgh_size, msgh_remote_port, msgh_local_port, msgh_voucher_port and msgh_id
     */
    private static final int SIZE_OFFSET = 4;
    private static final int REMOTE_PORT_OFFSET = 8;
    private static final int LOCAL_PORT_OFFSET = 12;
    private static final int VOUCHER_PORT_OFFSET = 16;
    private static final int ID_OFFSET = 20;

    private static final int DESCRIPTOR_TYPE_OFFSET = 11; // of each kind of them
    private static final int MACH_MSGH_BITS_PORTS = 0xffffff;

    private static final int REPLY_SIZE = 0x1000; // is enough for each reply of the server

    private final Emulator<?> emulator;
    private final PortSpace ports;
    private final MachPort task;
    private final Server server;
    private final PortRequests portRequests;
    private final TaskRequests taskRequests;
    private final int[] sender;

    private UnidbgPointer serverBuffer;
    private int serverBufferSize;

    /**
     * @param task         the port of the process, which its requests on ports are for
     * @param taskRequests answers a part of the messages to the kernel, null when the server gets them all
     */
    public MachMessenger(Emulator<?> emulator, PortSpace ports, MachPort task, TaskRequests taskRequests, Server server) {
        this.emulator = emulator;
        this.ports = ports;
        this.task = task;
        this.server = server;
        this.portRequests = new PortRequests(ports);
        this.taskRequests = taskRequests;
        // The uid and gid, then the audit id, both ids twice, the pid, the audit session and the version of the pid
        this.sender = new int[]{0, 0, -1, 0, 0, 0, 0, emulator.getPid(), 0, 1};
    }

    /**
     * @return what the receivers of its messages are told of the process: audit_token_t
     */
    public int[] getAuditToken() {
        return Arrays.copyOfRange(sender, 2, sender.length);
    }

    public TaskRequests getTaskRequests() {
        return taskRequests;
    }

    public PortSpace getPorts() {
        return ports;
    }

    /**
     * mach_msg_overwrite
     *
     * @param receiveBuffer where the message that is received goes
     */
    public MessageCall start(Pointer buffer, int option, int sendSize, int receiveSize, int receiveName, int timeout, Pointer receiveBuffer) {
        MessageCall call = new MessageCall(this, buffer, option, receiveSize, receiveName, timeout, receiveBuffer, null);
        return start(call, buffer, option, sendSize, null, new byte[0]);
    }

    /**
     * mach_msg2: the header of a message to send comes in the arguments, and with vectors something can go beside the message.
     *
     * @param bitsAndSize     the bits of the header, and the size of the message or how many vectors there are to send
     * @param ports           the remote and the local port of the header
     * @param voucherAndId    the rest of the header
     * @param receiveSize     the size of the buffer, or how many vectors there are to receive
     */
    public MessageCall start(Pointer data, long options, long bitsAndSize, long ports, long voucherAndId, int receiveSize, int receiveName, int timeout) {
        int option = (int) options;
        int sendSize = (int) (bitsAndSize >> 32);
        byte[] header = MachMessage.allocate(MachMessage.HEADER_SIZE).putInt((int) bitsAndSize).putInt(sendSize).putLong(ports).putLong(voucherAndId).array();
        if ((options & MACH64_MSG_VECTOR) == 0) {
            MessageCall call = new MessageCall(this, data, option, receiveSize, receiveName, timeout, data, null);
            return start(call, data, option, sendSize, header, new byte[0]);
        }
        if ((option & MACH_SEND_MSG) != 0 && sendSize != VECTORS || (option & MACH_RCV_MSG) != 0 && receiveSize != VECTORS) {
            throw new UnsupportedOperationException("mach_msg2 options=0x" + Long.toHexString(options) + ", vectors to send=" + sendSize + ", vectors to receive=" + receiveSize);
        }
        Pointer buffer = data.getPointer(0);
        Pointer auxiliary = data.getPointer(VECTOR_SIZE);
        Pointer receiveBuffer = data.getPointer(8);
        Pointer auxiliaryBuffer = data.getPointer(VECTOR_SIZE + 8);
        MessageCall call = new MessageCall(this, buffer, option, data.getInt(20), receiveName, timeout,
                receiveBuffer == null ? buffer : receiveBuffer, auxiliaryBuffer == null ? auxiliary : auxiliaryBuffer);
        int auxiliarySize = data.getInt(VECTOR_SIZE + 16);
        return start(call, buffer, option, data.getInt(16), header, auxiliarySize == 0 ? new byte[0] : auxiliary.getByteArray(0, auxiliarySize));
    }

    private static final int VECTORS = 2; // the message, and what goes beside it
    private static final int VECTOR_SIZE = 24; // mach_msg_vector_t: the address to send from, the one to receive to, both sizes

    /**
     * @param header what is taken in place of that in the buffer, null without one
     */
    private MessageCall start(MessageCall call, Pointer buffer, int option, int sendSize, byte[] header, byte[] auxiliary) {
        if ((option & MACH_SEND_MSG) == 0) {
            call.startReceive();
            return call;
        }
        List<Runnable> deallocations = new ArrayList<>();
        try {
            byte[] data = getData(buffer, sendSize);
            if (header != null) {
                System.arraycopy(header, 0, data, 0, header.length);
                ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).putInt(SIZE_OFFSET, sendSize);
            }
            MachMessage message = copyIn(data, option, deallocations);
            message.auxiliary = auxiliary;
            log.debug("send message={}", message);
            if (log.isTraceEnabled()) {
                log.trace("send body={}", Inspector.inspectString(message.body, message.toString()));
            }
            if (message.destination.port.isOutside()) {
                int result = request(message, data);
                if (result == MACH_MSG_SUCCESS) {
                    call.startReceive();
                } else {
                    call.fail(result);
                }
            } else {
                call.setMessage(message);
            }
        } catch (MachException e) {
            log.debug("send buffer={}, size={}, option=0x{}, error=0x{}", buffer, sendSize, Integer.toHexString(option), Integer.toHexString(e.result));
            call.fail(e.result);
        } finally {
            deallocations.forEach(Runnable::run);
        }
        return call;
    }

    private static byte[] getData(Pointer buffer, int size) throws MachException {
        if (size < MachMessage.HEADER_SIZE || size % 4 != 0) {
            throw new MachException(MACH_SEND_MSG_TOO_SMALL);
        }
        return buffer.getByteArray(0, size);
    }

    private static boolean isNoSend(int disposition) {
        return disposition < MACH_MSG_TYPE_MOVE_SEND || disposition > MACH_MSG_TYPE_MAKE_SEND_ONCE;
    }

    /**
     * Takes a message from the process with all that it carries.
     *
     * @param deallocations gets what takes the memory that goes with the message, of which a server reads the original
     */
    private MachMessage copyIn(byte[] data, int option, List<Runnable> deallocations) throws MachException {
        ByteBuffer header = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        int bits = header.getInt(0);
        int destination = header.getInt(REMOTE_PORT_OFFSET);
        int reply = header.getInt(LOCAL_PORT_OFFSET);
        int destinationDisposition = bits & 0xff;
        int replyDisposition = bits >> 8 & 0xff;
        int voucher = header.getInt(VOUCHER_PORT_OFFSET);
        int voucherDisposition = bits >> 16 & 0xff;
        if ((bits & ~(MACH_MSGH_BITS_COMPLEX | MACH_MSGH_BITS_PORTS)) != 0 || isNoSend(destinationDisposition) ||
                (replyDisposition == 0 ? reply != MACH_PORT_NULL : isNoSend(replyDisposition))) {
            throw new MachException(MACH_SEND_INVALID_HEADER);
        }
        if (voucherDisposition != 0 && !ports.canCopyInVoucher(voucher, voucherDisposition)) {
            throw new MachException(MACH_SEND_INVALID_VOUCHER);
        }
        PortRight[] rights = ports.copyInHeader(destination, destinationDisposition, reply, replyDisposition);
        if ((option & MACH_SEND_NOTIFY) != 0 && rights[0].type == MACH_MSG_TYPE_MOVE_SEND && !rights[0].port.isOutside() && rights[0].port.isFull()) {
            ports.armRequest(destination);
        }
        boolean complex = (bits & MACH_MSGH_BITS_COMPLEX) != 0;
        byte[] body = Arrays.copyOfRange(data, MachMessage.HEADER_SIZE, data.length);
        List<MessageDescriptor> descriptors = new ArrayList<>();
        MachMessage message = new MachMessage(header.getInt(ID_OFFSET), voucherDisposition == 0 ? voucher : MACH_PORT_NULL, complex, rights[0], rights[1],
                voucherDisposition == 0 ? PortRight.NONE : copyInRight(voucher, voucherDisposition), body, descriptors, sender);
        if (complex) {
            try {
                copyInDescriptors(ByteBuffer.wrap(body).order(ByteOrder.LITTLE_ENDIAN), descriptors, deallocations);
            } catch (MachException e) {
                message.destroy();
                throw e;
            }
        }
        return message;
    }

    private void copyInDescriptors(ByteBuffer body, List<MessageDescriptor> descriptors, List<Runnable> deallocations) throws MachException {
        int count = body.getInt(0);
        int[] offsets = new int[count];
        int offset = 4;
        for (int i = 0; i < count; i++) {
            offsets[i] = offset;
            if (offset + DESCRIPTOR_TYPE_OFFSET >= body.capacity()) {
                throw new MachException(MACH_SEND_MSG_TOO_SMALL);
            }
            offset += body.get(offset + DESCRIPTOR_TYPE_OFFSET) == MACH_MSG_PORT_DESCRIPTOR ? MessageDescriptor.Right.SIZE : MessageDescriptor.Memory.SIZE;
        }
        if (offset > body.capacity()) {
            throw new MachException(MACH_SEND_MSG_TOO_SMALL);
        }
        for (int start : offsets) {
            descriptors.add(copyInDescriptor(body, start, deallocations));
        }
    }

    private MessageDescriptor copyInDescriptor(ByteBuffer body, int offset, List<Runnable> deallocations) throws MachException {
        int type = body.get(offset + DESCRIPTOR_TYPE_OFFSET);
        switch (type) {
            case MACH_MSG_PORT_DESCRIPTOR:
                return new MessageDescriptor.Right(offset, copyInRight(body.getInt(offset), body.get(offset + 10)));
            case MACH_MSG_OOL_DESCRIPTOR: {
                int copy = body.get(offset + 9);
                if (copy != MACH_MSG_PHYSICAL_COPY && copy != MACH_MSG_VIRTUAL_COPY) {
                    throw new MachException(MACH_SEND_INVALID_TYPE);
                }
                return new MessageDescriptor.Memory(offset, copyInMemory(body, offset, body.getInt(offset + 12), deallocations), copy);
            }
            case MACH_MSG_OOL_PORTS_DESCRIPTOR: {
                int disposition = body.get(offset + 10);
                ByteBuffer names = ByteBuffer.wrap(copyInMemory(body, offset, body.getInt(offset + 12) * 4, deallocations)).order(ByteOrder.LITTLE_ENDIAN);
                List<PortRight> rights = new ArrayList<>();
                while (names.hasRemaining()) {
                    try {
                        rights.add(copyInRight(names.getInt(), disposition));
                    } catch (MachException e) {
                        rights.forEach(PortRight::release);
                        throw e;
                    }
                }
                return new MessageDescriptor.Rights(offset, PortRight.toType(disposition), rights);
            }
            default:
                throw new UnsupportedOperationException("type=" + type + ", offset=" + offset + ", body=" + Arrays.toString(body.array()));
        }
    }

    private PortRight copyInRight(int name, int disposition) throws MachException {
        if (!Mach.isValid(name)) {
            return PortRight.createInvalid(disposition, name);
        }
        PortRight right = ports.copyIn(name, disposition);
        if (right == null) {
            throw new MachException(MACH_SEND_INVALID_RIGHT);
        }
        return right;
    }

    /**
     * @param offset where the descriptor has the address, and behind it whether the memory goes with the message
     */
    private byte[] copyInMemory(ByteBuffer body, int offset, int size, List<Runnable> deallocations) {
        if (size == 0) {
            return new byte[0];
        }
        long address = body.getLong(offset);
        if (body.get(offset + 8) != 0) {
            long pageSize = emulator.getPageSize();
            long start = address & -pageSize;
            deallocations.add(() -> emulator.getMemory().munmap(start, (int) (ARM.alignSize(address + size, pageSize) - start)));
        }
        return emulator.getBackend().mem_read(address, size);
    }

    /**
     * Has the kernel or a service handle a message, and sends the reply.
     */
    private int request(MachMessage request, byte[] data) {
        request.releaseDestination();
        request.voucher.release();
        MachPort port = request.destination.port;
        MachService service = port.getService();
        MachMessage reply = service != null ? askService(service, request) : askKernel(port, request);
        if (reply == null) {
            if (service != null) {
                return MACH_MSG_SUCCESS;
            }
            UnidbgPointer message = getServerBuffer(data);
            int result = server.handle(message, request);
            if (result != MACH_MSG_SUCCESS) {
                return result;
            }
            if (message.getInt(ID_OFFSET) == request.id) {
                return MACH_MSG_SUCCESS; // there is no reply to it
            }
            byte[] body = message.getByteArray(MachMessage.HEADER_SIZE, message.getInt(SIZE_OFFSET) - MachMessage.HEADER_SIZE);
            reply = request.createReply((message.getInt(0) & MACH_MSGH_BITS_COMPLEX) != 0, body, Collections.emptyList());
        }
        if (reply.destination.isValid()) {
            deliver(reply);
        } else {
            reply.releaseContents();
        }
        return MACH_MSG_SUCCESS;
    }

    private static MachMessage askService(MachService service, MachMessage request) {
        try {
            return service.handle(request);
        } catch (RuntimeException e) {
            throw new IllegalStateException(Inspector.inspectString(request.body, service.getClass().getName() + " fails for " + request), e);
        }
    }

    /**
     * @return null when the server knows the message
     */
    private MachMessage askKernel(MachPort port, MachMessage request) {
        MachMessage reply = port == task || request.id == PortRequests.HOST_CREATE_MACH_VOUCHER ? portRequests.handle(request) : null;
        return reply == null && taskRequests != null ? taskRequests.handle(request) : reply;
    }

    private UnidbgPointer getServerBuffer(byte[] data) {
        int size = Math.max(data.length, REPLY_SIZE);
        if (size > serverBufferSize) {
            serverBuffer = emulator.getMemory().malloc(size, true).getPointer();
            serverBufferSize = size;
        }
        serverBuffer.write(Arrays.copyOf(data, size));
        return serverBuffer;
    }

    /**
     * Puts a message in the queue of its port, or destroys it when that has died meanwhile.
     */
    void deliver(MachMessage message) {
        MachPort port = message.destination.port;
        if (port.isActive()) {
            port.send(message);
        } else {
            message.destroy();
        }
    }

    /**
     * Gives a message back that was not sent. Its header tells of the rights as they were received, so that
     * mach_msg_destroy can give them up.
     */
    void giveBack(MachMessage message, Pointer buffer) {
        int destination = ports.copyOut(message.destination);
        int reply = ports.copyOut(message.reply);
        write(message, buffer, message.destination.type | message.reply.type << 8, destination, reply, true);
    }

    /**
     * Writes the header and the body with what the message carries.
     *
     * @param wantsVoucher whether the process gets the voucher
     */
    private void write(MachMessage message, Pointer buffer, int bits, int remotePort, int localPort, boolean wantsVoucher) {
        int voucherPort = message.reserved;
        if (wantsVoucher) {
            bits |= message.voucher.type << 16;
            voucherPort |= ports.copyOut(message.voucher);
        } else {
            message.voucher.release();
        }
        writeHeader(message, buffer, bits | (message.complex ? MACH_MSGH_BITS_COMPLEX : 0), message.getSize(), remotePort, localPort, voucherPort);
        ByteBuffer body = ByteBuffer.wrap(message.body).order(ByteOrder.LITTLE_ENDIAN);
        message.descriptors.forEach(descriptor -> descriptor.copyOut(emulator, ports, body));
        buffer.write(MachMessage.HEADER_SIZE, message.body, 0, message.body.length);
    }

    private static void writeHeader(MachMessage message, Pointer buffer, int bits, int size, int remotePort, int localPort, int voucherPort) {
        byte[] header = MachMessage.allocate(MachMessage.HEADER_SIZE).putInt(bits).putInt(size).putInt(remotePort).putInt(localPort).putInt(voucherPort).putInt(message.id).array();
        buffer.write(0, header, 0, header.length);
    }

    /**
     * @return how large a buffer has to be for the first message of a port that has one
     */
    public int getReceiveSize(MachPort port, int option) {
        MachMessage message = port.peek();
        return message.getSize() + createTrailer(message, port, option).length;
    }

    /**
     * @return how much goes beside the first message of a port that has one
     */
    public int getAuxiliarySize(MachPort port) {
        return port.peek().auxiliary.length;
    }

    /**
     * Receives the first message of a port that has one for an event. What goes beside it follows it in the buffer.
     */
    public int receive(MachPort port, long address, int option, int size) {
        int auxiliarySize = getAuxiliarySize(port);
        Pointer auxiliaryBuffer = auxiliarySize == 0 ? null : emulator.getMemory().pointer(address + getReceiveSize(port, option));
        return receive(port, emulator.getMemory().pointer(address), option, size - auxiliarySize, auxiliaryBuffer);
    }

    /**
     * Receives the first message of a port that has one.
     *
     * @param auxiliaryBuffer gets what goes beside the message, null when the process does not want it
     */
    int receive(MachPort port, Pointer buffer, int option, int size, Pointer auxiliaryBuffer) {
        MachMessage message = port.peek();
        byte[] trailer = createTrailer(message, port, option);
        boolean tooLarge = Integer.compareUnsigned(message.getSize() + trailer.length, size) > 0;
        if (log.isDebugEnabled()) {
            log.debug("receive port={}, buffer={}, option=0x{}, size={}, tooLarge={}, message={}", port, buffer, Integer.toHexString(option), size, tooLarge, message);
        }
        if (tooLarge && (option & MACH_RCV_LARGE) != 0) { // it stays where it is
            buffer.setInt(SIZE_OFFSET, message.getSize());
            if ((option & MACH_RCV_LARGE_IDENTITY) != 0) {
                buffer.setInt(LOCAL_PORT_OFFSET, port.getName());
            }
            return MACH_RCV_TOO_LARGE;
        }
        port.take();
        port.sequence++;
        message.releaseDestination();
        int bits = message.reply.type | message.destination.type << 8;
        if (tooLarge) { // only the header is left of it
            message.releaseContents();
            writeHeader(message, buffer, bits | (message.complex ? MACH_MSGH_BITS_COMPLEX : 0), MachMessage.HEADER_SIZE, message.reply.name, port.getName(), message.reserved);
            buffer.write(MachMessage.HEADER_SIZE, trailer, 0, trailer.length);
            return MACH_RCV_TOO_LARGE;
        }
        write(message, buffer, bits, ports.copyOut(message.reply), port.getName(), (option & MACH_RCV_VOUCHER) != 0);
        buffer.write(message.getSize(), trailer, 0, trailer.length);
        if (auxiliaryBuffer != null) {
            byte[] auxiliary = message.auxiliary.length == 0 ? new byte[AUXILIARY_HEADER_SIZE] : message.auxiliary;
            auxiliaryBuffer.write(0, auxiliary, 0, auxiliary.length);
        }
        return MACH_MSG_SUCCESS;
    }

    private static final int AUXILIARY_HEADER_SIZE = 8; // mach_msg_aux_header_t, of which the size is 0 when there is nothing

    private static final int[] TRAILER_SIZES = {
            8, // MACH_RCV_TRAILER_NULL
            12, // MACH_RCV_TRAILER_SEQNO
            20, // MACH_RCV_TRAILER_SENDER
            52, // MACH_RCV_TRAILER_AUDIT
            60 // MACH_RCV_TRAILER_CTX
    };
    private static final int MAX_TRAILER_SIZE = 68; // mach_msg_mac_trailer_t

    /**
     * What follows a message: the type, the size, the sequence number, the sender, the context of the port, and what is for
     * access control. How much of it the receiver gets depends on what it asks for.
     */
    private static byte[] createTrailer(MachMessage message, MachPort port, int option) {
        int elements = option >> 24 & 0xf;
        int size = elements < TRAILER_SIZES.length ? TRAILER_SIZES[elements] : MAX_TRAILER_SIZE;
        ByteBuffer trailer = MachMessage.allocate(MAX_TRAILER_SIZE).putInt(0).putInt(size).putInt(port.sequence);
        Arrays.stream(message.sender).forEach(trailer::putInt);
        trailer.putLong(port.context);
        return Arrays.copyOf(trailer.array(), size);
    }

}
