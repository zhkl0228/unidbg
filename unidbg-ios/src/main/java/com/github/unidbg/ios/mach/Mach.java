package com.github.unidbg.ios.mach;

/**
 * What mach/kern_return.h, mach/port.h, mach/message.h and mach/notify.h define.
 */
public interface Mach {

    int MIG_BAD_ID = -303; // of a server that does not know the request
    int KERN_SUCCESS = 0;
    int KERN_INVALID_ADDRESS = 1; /* Specified address is not currently valid. */
    int KERN_PROTECTION_FAILURE = 2; /* Specified memory is valid, but does not permit the required forms of access. */
    int KERN_NO_SPACE = 3; /* The address range specified is already in use, or no address range of the size specified could be found. */
    int KERN_INVALID_ARGUMENT = 4;
    int KERN_FAILURE = 5;
    int KERN_ALREADY_IN_SET = 11; /* The receive right is already a member of the portset. */
    int KERN_NOT_IN_SET = 12; /* The receive right is not a member of a port set. */
    int KERN_NAME_EXISTS = 13; /* The name already denotes a right in the task. */
    int KERN_ABORTED = 14; /* The operation was aborted. */
    int KERN_INVALID_NAME = 15; /* The name doesn't denote a right in the task. */
    int KERN_INVALID_RIGHT = 17; /* The name denotes a right, but not an appropriate right. */
    int KERN_INVALID_VALUE = 18; /* A blatant range error. */
    int KERN_UREFS_OVERFLOW = 19; /* Operation would overflow limit on user-references. */
    int KERN_INVALID_CAPABILITY = 20; /* The supplied (port) capability is improper. */
    int KERN_RIGHT_EXISTS = 21; /* The task already has send or receive rights for the port under another name. */
    int KERN_TERMINATED = 37; /* Object has been terminated and is no longer available. */
    int KERN_NOT_SUPPORTED = 46; /* Empty thread activation (No thread linked to it) */
    int KERN_OPERATION_TIMED_OUT = 49; /* The operation (i.e. a wait) timed out. */

    int MACH_PORT_NULL = 0;
    int MACH_PORT_DEAD = -1;

    int MACH_PORT_RIGHT_SEND = 0;
    int MACH_PORT_RIGHT_RECEIVE = 1;
    int MACH_PORT_RIGHT_SEND_ONCE = 2;
    int MACH_PORT_RIGHT_PORT_SET = 3;
    int MACH_PORT_RIGHT_DEAD_NAME = 4;
    int MACH_PORT_RIGHT_NUMBER = 6;

    int MACH_PORT_TYPE_SEND = 0x10000;
    int MACH_PORT_TYPE_RECEIVE = 0x20000;
    int MACH_PORT_TYPE_SEND_ONCE = 0x40000;
    int MACH_PORT_TYPE_PORT_SET = 0x80000;
    int MACH_PORT_TYPE_DEAD_NAME = 0x100000;
    int MACH_PORT_TYPE_DNREQUEST = 0x80000000;
    int MACH_PORT_TYPE_SPREQUEST = 0x40000000;
    int MACH_PORT_TYPE_SPREQUEST_DELAYED = 0x20000000;

    int MACH_PORT_UREFS_MAX = 0xffff;

    int MACH_PORT_QLIMIT_DEFAULT = 5;
    int MACH_PORT_QLIMIT_MAX = 1024;

    int MACH_PORT_LIMITS_INFO = 1;
    int MACH_PORT_RECEIVE_STATUS = 2;
    int MACH_PORT_TEMPOWNER = 4; /* indicates receive right will be reassigned to another task */

    int MACH_PORT_STATUS_FLAG_TEMPOWNER = 0x01;
    int MACH_PORT_STATUS_FLAG_GUARDED = 0x02;
    int MACH_PORT_STATUS_FLAG_STRICT_GUARD = 0x04;
    int MACH_PORT_STATUS_FLAG_IMP_DONATION = 0x08;

    int MPO_CONTEXT_AS_GUARD = 0x01; /* Add guard to the port */
    int MPO_QLIMIT = 0x02; /* Set qlimit for the port msg queue */
    int MPO_TEMPOWNER = 0x04; /* Set the tempowner bit of the port */
    int MPO_IMPORTANCE_RECEIVER = 0x08; /* Mark the port as importance receiver */
    int MPO_INSERT_SEND_RIGHT = 0x10; /* Insert a send right for the port */
    int MPO_STRICT = 0x20; /* Apply strict guarding for port */
    int MPO_IMMOVABLE_RECEIVE = 0x80; /* Mark the port as immovable; protected by the guard context */
    int MPO_CONNECTION_PORT = 0x800; /* Derive new peer connection port from a given service port */
    int MPO_REPLY_PORT = 0x1000; /* Designate port as a reply port. */
    int MPO_ENFORCE_REPLY_PORT_SEMANTICS = 0x2000; /* When talking to this port, local port of mach msg needs to follow reply port semantics.*/

    int MACH_MSG_TYPE_MOVE_RECEIVE = 16; /* Must hold receive rights */
    int MACH_MSG_TYPE_MOVE_SEND = 17; /* Must hold send rights */
    int MACH_MSG_TYPE_MOVE_SEND_ONCE = 18; /* Must hold sendonce rights */
    int MACH_MSG_TYPE_COPY_SEND = 19; /* Must hold send rights */
    int MACH_MSG_TYPE_MAKE_SEND = 20; /* Must hold receive rights */
    int MACH_MSG_TYPE_MAKE_SEND_ONCE = 21; /* Must hold receive rights */

    int MACH_MSGH_BITS_COMPLEX = 0x80000000;

    int MACH_MSG_PORT_DESCRIPTOR = 0;
    int MACH_MSG_OOL_DESCRIPTOR = 1;
    int MACH_MSG_OOL_PORTS_DESCRIPTOR = 2;

    int MACH_MSG_PHYSICAL_COPY = 0;
    int MACH_MSG_VIRTUAL_COPY = 1;

    int MACH_SEND_MSG = 0x00000001;
    int MACH_RCV_MSG = 0x00000002;
    int MACH_RCV_LARGE = 0x00000004; /* report large message sizes */
    int MACH_RCV_LARGE_IDENTITY = 0x00000008; /* identify source of large messages */
    int MACH_SEND_TIMEOUT = 0x00000010; /* timeout value applies to send */
    int MACH_SEND_NOTIFY = 0x00000080; /* arm send-possible notify */
    int MACH_RCV_TIMEOUT = 0x00000100; /* timeout value applies to receive */
    int MACH_RCV_VOUCHER = 0x00000800; /* willing to receive voucher port */
    long MACH64_MSG_VECTOR = 0x0000000100000000L; /* send and receive message as vectors */

    int MACH_MSG_SUCCESS = 0;
    int MACH_SEND_INVALID_DEST = 0x10000003; /* Bogus destination port. */
    int MACH_SEND_TIMED_OUT = 0x10000004; /* Message not sent before timeout expired. */
    int MACH_SEND_INTERRUPTED = 0x10000007; /* Software interrupt. */
    int MACH_SEND_MSG_TOO_SMALL = 0x10000008; /* Data doesn't contain a complete message. */
    int MACH_SEND_INVALID_VOUCHER = 0x10000005; /* Bogus voucher port. */
    int MACH_SEND_INVALID_REPLY = 0x10000009; /* Bogus reply port. */
    int MACH_SEND_INVALID_RIGHT = 0x1000000a; /* Bogus port rights in the message body. */
    int MACH_SEND_INVALID_TYPE = 0x1000000f; /* Invalid msg-type specification. */
    int MACH_SEND_INVALID_HEADER = 0x10000010; /* A field in the header had a bad value. */
    int MACH_RCV_INVALID_NAME = 0x10004002; /* Bogus name for receive port/port-set. */
    int MACH_RCV_TIMED_OUT = 0x10004003; /* Didn't get a message within the timeout value. */
    int MACH_RCV_TOO_LARGE = 0x10004004; /* Message buffer is not large enough for inline data. */
    int MACH_RCV_INTERRUPTED = 0x10004005; /* Software interrupt. */
    int MACH_RCV_PORT_CHANGED = 0x10004006; /* The receive right was sent away or destroyed during the receive. */

    int MACH_NOTIFY_PORT_DELETED = 65; /* A send or send-once right was deleted. */
    int MACH_NOTIFY_SEND_POSSIBLE = 66; /* Now possible to send using specified right */
    int MACH_NOTIFY_PORT_DESTROYED = 69; /* A receive right was (would have been) deallocated */
    int MACH_NOTIFY_NO_SENDERS = 70; /* Receive right has no extant send rights */
    int MACH_NOTIFY_SEND_ONCE = 71; /* An extant send-once right died */
    int MACH_NOTIFY_DEAD_NAME = 72; /* Send or send-once right died, leaving a dead-name */

    static boolean isValid(int name) {
        return name != MACH_PORT_NULL && name != MACH_PORT_DEAD;
    }

}
