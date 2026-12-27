package com.github.unidbg.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.linux.file.SocketIO;
import com.github.unidbg.linux.file.TcpSocket;
import com.github.unidbg.linux.struct.MessageHeader;
import com.sun.jna.Memory;

/**
 * Receives one message for recvmsg or recvmmsg.
 */
final class MessageReception {

    private final Emulator<?> emulator;
    private final SocketIO socket;
    private final MessageHeader message;
    private final int flags;
    private final int capacity;
    private final Memory buffer;

    MessageReception(Emulator<?> emulator, SocketIO socket, MessageHeader message, int flags) {
        this.emulator = emulator;
        this.socket = socket;
        this.message = message;
        this.flags = flags;
        this.capacity = message.getCapacity();
        this.buffer = new Memory(Math.max(capacity, 1));
    }

    int getCapacity() {
        return capacity;
    }

    /**
     * @param offset how much was received before, which only a call with MSG_WAITALL has
     * @return the size, also when the message is longer than what the guest has space for, or a negative errno
     */
    int receive(int offset) {
        int receiveFlags = flags & (SocketIO.MSG_PEEK | SocketIO.MSG_TRUNC) | (socket.hasMessages() ? SocketIO.MSG_TRUNC : 0);
        return socket.receiveMessage(emulator.getBackend(), buffer.share(offset), capacity - offset, receiveFlags, message.getName(), message.getNameLengthPointer());
    }

    private boolean isDropped() {
        return socket instanceof TcpSocket && (flags & SocketIO.MSG_TRUNC) != 0;
    }

    /**
     * Fills in the message.
     *
     * @param received what {@link #receive(int)} gave
     * @return what the call returns
     */
    int finish(int received) {
        if (received < 0) {
            return received;
        }
        if (!isDropped()) {
            message.setData(buffer, received);
        }
        boolean closeOnExec = (flags & SocketIO.MSG_CMSG_CLOEXEC) != 0;
        int lost = socket.writeControl(message.getControl(), message.getControlLengthPointer(), closeOnExec);
        message.setFlags(lost | flags & SocketIO.MSG_CMSG_CLOEXEC | (received > capacity ? SocketIO.MSG_TRUNC : 0));
        return (flags & SocketIO.MSG_TRUNC) != 0 ? received : Math.min(received, capacity);
    }

}
