package com.github.unidbg.ios.mach;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.pointer.UnidbgPointer;
import unicorn.UnicornConst;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.List;

/**
 * What a message carries besides its bytes. The descriptors are at the start of the body.
 */
abstract class MessageDescriptor implements Mach {

    final int offset; // in the body

    MessageDescriptor(int offset) {
        this.offset = offset;
    }

    /**
     * Gives it to the receiver, and tells of it in the body.
     */
    abstract void copyOut(Emulator<?> emulator, PortSpace ports, ByteBuffer body);

    /**
     * @return how many bytes of the body it takes
     */
    abstract int getSize();

    /**
     * Nobody gets it.
     */
    void release() {
    }

    /**
     * mach_msg_port_descriptor_t: the name, 6 bytes of padding, the disposition and the type
     */
    static final class Right extends MessageDescriptor {

        static final int SIZE = 12;

        private final PortRight right;

        Right(int offset, PortRight right) {
            super(offset);
            this.right = right;
        }

        PortRight getRight() {
            return right;
        }

        @Override
        int getSize() {
            return SIZE;
        }

        @Override
        void copyOut(Emulator<?> emulator, PortSpace ports, ByteBuffer body) {
            body.putInt(offset, ports.copyOut(right));
            body.putInt(offset + 4, 0);
            body.putInt(offset + 8, right.type << 16 | MACH_MSG_PORT_DESCRIPTOR << 24);
        }

        @Override
        void release() {
            right.release();
        }

        @Override
        public String toString() {
            return "Right{" + right + '}';
        }
    }

    /**
     * mach_msg_ool_descriptor64_t: the address, deallocate, copy, a byte of padding, the type and the size
     */
    static final class Memory extends MessageDescriptor {

        static final int SIZE = 16;

        private final byte[] data;
        private final int copy;

        Memory(int offset, byte[] data, int copy) {
            super(offset);
            this.data = data;
            this.copy = copy;
        }

        byte[] getData() {
            return data;
        }

        @Override
        int getSize() {
            return SIZE;
        }

        @Override
        void copyOut(Emulator<?> emulator, PortSpace ports, ByteBuffer body) {
            body.putLong(offset, allocate(emulator, data));
            body.putInt(offset + 8, (copy == MACH_MSG_VIRTUAL_COPY ? 1 : 0) | copy << 8 | MACH_MSG_OOL_DESCRIPTOR << 24);
            body.putInt(offset + 12, data.length);
        }

        @Override
        public String toString() {
            return "Memory{size=" + data.length + '}';
        }
    }

    /**
     * mach_msg_ool_ports_descriptor64_t: the address, deallocate, copy, the disposition, the type and the count
     */
    static final class Rights extends MessageDescriptor {

        static final int SIZE = 16;

        private final int type; // of each of them
        private final List<PortRight> rights;

        Rights(int offset, int type, List<PortRight> rights) {
            super(offset);
            this.type = type;
            this.rights = rights;
        }

        List<PortRight> getRights() {
            return rights;
        }

        @Override
        int getSize() {
            return SIZE;
        }

        @Override
        void copyOut(Emulator<?> emulator, PortSpace ports, ByteBuffer body) {
            ByteBuffer names = MachMessage.allocate(rights.size() * 4);
            rights.forEach(right -> names.putInt(ports.copyOut(right)));
            body.putLong(offset, allocate(emulator, names.array()));
            body.putInt(offset + 8, 1 | MACH_MSG_VIRTUAL_COPY << 8 | type << 16 | MACH_MSG_OOL_PORTS_DESCRIPTOR << 24);
            body.putInt(offset + 12, rights.size());
        }

        @Override
        void release() {
            rights.forEach(PortRight::release);
        }

        @Override
        public String toString() {
            return "Rights" + rights;
        }
    }

    /**
     * @return the address of new memory of the receiver, 0 for none
     */
    private static long allocate(Emulator<?> emulator, byte[] data) {
        if (data.length == 0) {
            return 0;
        }
        int size = (int) ARM.alignSize(data.length, emulator.getPageSize());
        UnidbgPointer pointer = emulator.getMemory().mmap(size, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
        pointer.write(Arrays.copyOf(data, size));
        return pointer.peer;
    }

}
