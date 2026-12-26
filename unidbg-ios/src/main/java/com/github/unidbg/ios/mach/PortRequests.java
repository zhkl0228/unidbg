package com.github.unidbg.ios.mach;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

/**
 * The calls of mach_port.defs that a library makes with a message to the task, since the kernel has no trap for them.
 */
final class PortRequests implements Mach {

    private static final int NAMES = 3200;
    private static final int TYPE = 3201;
    private static final int RENAME = 3202;
    private static final int GET_REFS = 3207;
    private static final int SET_MSCOUNT = 3210;
    private static final int GET_SET_STATUS = 3211;
    private static final int REQUEST_NOTIFICATION = 3213;
    private static final int EXTRACT_RIGHT = 3215;
    private static final int SET_SEQNO = 3216;
    private static final int GET_ATTRIBUTES = 3217;
    private static final int SET_ATTRIBUTES = 3218;
    private static final int GET_SRIGHTS = 3222;
    private static final int GET_CONTEXT = 3228;
    private static final int SET_CONTEXT = 3229;

    /**
     * Where the arguments of a message without descriptors begin, behind the NDR_record_t.
     */
    private static final int ARGUMENTS = MachMessage.NDR_SIZE;

    private static final int COUNT_SIZE = 4; // msgh_descriptor_count

    private final PortSpace ports;

    PortRequests(PortSpace ports) {
        this.ports = ports;
    }

    /**
     * @return the reply, null for another message
     */
    MachMessage handle(MachMessage request) {
        switch (request.id) {
            case NAMES:
                return getNames(request);
            case RENAME:
                return request.createReply(KERN_NOT_SUPPORTED);
            case REQUEST_NOTIFICATION:
                return requestNotification(request, getBody(request));
            case TYPE:
            case GET_REFS:
            case GET_SET_STATUS:
            case EXTRACT_RIGHT:
            case SET_MSCOUNT:
            case SET_SEQNO:
            case GET_ATTRIBUTES:
            case SET_ATTRIBUTES:
            case GET_SRIGHTS:
            case GET_CONTEXT:
            case SET_CONTEXT: {
                ByteBuffer body = getBody(request);
                return handle(request, body, body.getInt(ARGUMENTS));
            }
            default:
                return null;
        }
    }

    private static ByteBuffer getBody(MachMessage request) {
        return ByteBuffer.wrap(request.body).order(ByteOrder.LITTLE_ENDIAN);
    }

    /**
     * Handles a request whose first argument is a name.
     */
    private MachMessage handle(MachMessage request, ByteBuffer body, int name) {
        switch (request.id) {
            case TYPE: {
                int type = ports.getType(name) & ~(MACH_PORT_TYPE_SPREQUEST | MACH_PORT_TYPE_SPREQUEST_DELAYED);
                return type == 0 ? request.createReply(KERN_INVALID_NAME) : request.createReply(KERN_SUCCESS, type);
            }
            case GET_REFS:
                return getReferences(request, name, body.getInt(ARGUMENTS + 4));
            case GET_SET_STATUS:
                return getSetStatus(request, name);
            case EXTRACT_RIGHT:
                return extractRight(request, name, body.getInt(ARGUMENTS + 4));
            default: {
                int result = ports.checkReceive(name);
                return result == KERN_SUCCESS ? handle(request, body, name, ports.getPort(name)) : request.createReply(result);
            }
        }
    }

    /**
     * Handles a request that is for a receive right.
     */
    private MachMessage handle(MachMessage request, ByteBuffer body, int name, MachPort port) {
        switch (request.id) {
            case SET_MSCOUNT:
                port.makeSendCount = body.getInt(ARGUMENTS + 4);
                return request.createReply(KERN_SUCCESS);
            case SET_SEQNO:
                port.sequence = body.getInt(ARGUMENTS + 4);
                return request.createReply(KERN_SUCCESS);
            case GET_ATTRIBUTES:
                return getAttributes(request, port, body.getInt(ARGUMENTS + 4));
            case SET_ATTRIBUTES:
                return setAttributes(request, port, body.getInt(ARGUMENTS + 4), body);
            case GET_SRIGHTS:
                return request.createReply(KERN_SUCCESS, port.sendRights);
            case GET_CONTEXT: {
                long context = port.strictGuard ? 0 : port.context;
                return request.createReply(KERN_SUCCESS, (int) context, (int) (context >>> 32));
            }
            case SET_CONTEXT:
                return request.createReply(ports.setContext(name, body.getLong(ARGUMENTS + 4)));
            default:
                throw new IllegalStateException("request=" + request);
        }
    }

    private static byte[] toBytes(List<Integer> values) {
        ByteBuffer buffer = MachMessage.allocate(values.size() * 4);
        values.forEach(buffer::putInt);
        return buffer.array();
    }

    private MachMessage getNames(MachMessage request) {
        List<Integer> names = ports.getNames();
        List<Integer> types = new ArrayList<>();
        names.forEach(name -> types.add(ports.getType(name)));
        return request.createReply(new byte[][]{toBytes(names), toBytes(types)}, names.size(), types.size());
    }

    private MachMessage getSetStatus(MachMessage request, int name) {
        int result = ports.checkSet(name);
        if (result != KERN_SUCCESS) {
            return request.createReply(result);
        }
        List<Integer> members = new ArrayList<>();
        ports.getSet(name).getMembers().forEach(port -> members.add(port.getName()));
        return request.createReply(new byte[][]{toBytes(members)}, members.size());
    }

    private MachMessage getReferences(MachMessage request, int name, int right) {
        if (Integer.compareUnsigned(right, MACH_PORT_RIGHT_NUMBER) >= 0) {
            return request.createReply(KERN_INVALID_VALUE);
        }
        if (Mach.isValid(name)) {
            return ports.hasName(name) ? request.createReply(KERN_SUCCESS, ports.getReferences(name, right)) : request.createReply(KERN_INVALID_NAME);
        }
        return right == MACH_PORT_RIGHT_SEND || right == MACH_PORT_RIGHT_SEND_ONCE ? request.createReply(KERN_SUCCESS, 1) : request.createReply(KERN_INVALID_NAME);
    }

    private MachMessage extractRight(MachMessage request, int name, int disposition) {
        if (!Mach.isValid(name)) {
            return request.createReply(KERN_INVALID_RIGHT);
        }
        if (!ports.hasName(name)) {
            return request.createReply(KERN_INVALID_NAME);
        }
        PortRight right = ports.copyIn(name, disposition);
        return right == null ? request.createReply(KERN_INVALID_RIGHT) : request.createReply(right);
    }

    /**
     * The message has the descriptor of the right to the port for the notification, then the name, the id and sync.
     */
    private MachMessage requestNotification(MachMessage request, ByteBuffer body) {
        int arguments = COUNT_SIZE + MessageDescriptor.Right.SIZE + MachMessage.NDR_SIZE;
        int name = body.getInt(arguments);
        int id = body.getInt(arguments + 4);
        int sync = body.getInt(arguments + 8);
        MessageDescriptor descriptor = request.descriptors.get(0);
        PortRight notify = ((MessageDescriptor.Right) descriptor).getRight();
        if (notify.name == MACH_PORT_DEAD) {
            return request.createReply(KERN_INVALID_CAPABILITY);
        }
        MachPort port = ports.getPort(name);
        MachPort previous = null;
        int result;
        switch (id) {
            case MACH_NOTIFY_PORT_DESTROYED:
                result = sync == 0 ? ports.checkReceive(name) : KERN_INVALID_VALUE;
                if (result == KERN_SUCCESS) {
                    previous = port.destroyedRequest;
                    port.destroyedRequest = notify.port;
                }
                break;
            case MACH_NOTIFY_NO_SENDERS:
                result = ports.checkReceive(name);
                if (result == KERN_SUCCESS) {
                    previous = port.requestNoSenders(notify.port, sync);
                }
                break;
            case MACH_NOTIFY_SEND_POSSIBLE:
            case MACH_NOTIFY_DEAD_NAME:
                previous = ports.getRequest(name);
                result = Mach.isValid(name) ? ports.request(name, id == MACH_NOTIFY_SEND_POSSIBLE, sync != 0, notify.port) : KERN_INVALID_ARGUMENT;
                break;
            default:
                result = KERN_INVALID_VALUE;
                break;
        }
        if (result != KERN_SUCCESS) {
            descriptor.release();
            return request.createReply(result);
        }
        return request.createReply(previous == null ? PortRight.createInvalid(MACH_MSG_TYPE_MOVE_SEND_ONCE, MACH_PORT_NULL) : new PortRight(previous, MACH_MSG_TYPE_MOVE_SEND_ONCE));
    }

    private static MachMessage getAttributes(MachMessage request, MachPort port, int flavor) {
        switch (flavor) {
            case MACH_PORT_LIMITS_INFO:
                return request.createReply(KERN_SUCCESS, 1, port.limit);
            case MACH_PORT_RECEIVE_STATUS: { // mach_port_status_t
                int flags = (port.temporaryOwner ? MACH_PORT_STATUS_FLAG_TEMPOWNER | MACH_PORT_STATUS_FLAG_IMP_DONATION : 0) |
                        (port.guarded ? MACH_PORT_STATUS_FLAG_GUARDED : 0) |
                        (port.strictGuard ? MACH_PORT_STATUS_FLAG_STRICT_GUARD : 0);
                port.refresh();
                return request.createReply(KERN_SUCCESS, 10, port.getSets().size(), port.sequence, port.makeSendCount, port.limit, port.getMessageCount(), port.sendOnceRights,
                        port.sendRights > 0 ? 1 : 0, port.destroyedRequest == null ? 0 : 1, port.noSendersRequest == null ? 0 : 1, flags);
            }
            default:
                throw new UnsupportedOperationException("mach_port_get_attributes flavor=" + flavor + ", port=" + port);
        }
    }

    /**
     * The arguments are the name, the flavor, the count and what it has.
     */
    private static MachMessage setAttributes(MachMessage request, MachPort port, int flavor, ByteBuffer body) {
        switch (flavor) {
            case MACH_PORT_LIMITS_INFO: {
                int limit = body.getInt(ARGUMENTS + 12);
                if (PortSpace.isInvalidLimit(limit)) {
                    return request.createReply(KERN_INVALID_VALUE);
                }
                port.limit = limit;
                return request.createReply(KERN_SUCCESS);
            }
            case MACH_PORT_TEMPOWNER:
                port.temporaryOwner = true;
                return request.createReply(KERN_SUCCESS);
            default:
                throw new UnsupportedOperationException("mach_port_set_attributes flavor=" + flavor + ", port=" + port);
        }
    }

}
