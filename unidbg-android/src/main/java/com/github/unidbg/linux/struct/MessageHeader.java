package com.github.unidbg.linux.struct;

import com.github.unidbg.Emulator;
import com.github.unidbg.unix.BlockingSyscallHandler;
import com.sun.jna.Pointer;

/**
 * A struct msghdr of the guest. Each field takes as much as a pointer, and those that are numbers are read as an int.
 */
public final class MessageHeader {

    private static final int NAME = 0, NAME_LENGTH = 1, VECTOR = 2, VECTOR_LENGTH = 3, CONTROL = 4, CONTROL_LENGTH = 5, FLAGS = 6;
    private static final int LENGTH = 7; // behind it in a struct mmsghdr
    private static final int SIZE_OF_SEVERAL = 8;

    /**
     * @return one of the messages of sendmmsg and recvmmsg
     */
    public static MessageHeader at(Emulator<?> emulator, Pointer messages, int index) {
        return new MessageHeader(emulator, messages.share((long) index * SIZE_OF_SEVERAL * emulator.getPointerSize()));
    }

    private final Emulator<?> emulator;
    private final Pointer pointer;

    public MessageHeader(Emulator<?> emulator, Pointer pointer) {
        this.emulator = emulator;
        this.pointer = pointer;
    }

    private long getOffset(int field) {
        return (long) field * emulator.getPointerSize();
    }

    private Pointer getPointer(int field) {
        return pointer.getPointer(getOffset(field));
    }

    private int getInt(int field) {
        return pointer.getInt(getOffset(field));
    }

    /**
     * @return the address, null for none
     */
    public Pointer getName() {
        return getPointer(NAME);
    }

    public int getNameLength() {
        return getInt(NAME_LENGTH);
    }

    /**
     * @return where a receive puts the length of the address, null when it gives none
     */
    public Pointer getNameLengthPointer() {
        return getName() == null ? null : pointer.share(getOffset(NAME_LENGTH));
    }

    public byte[] getData() {
        return BlockingSyscallHandler.gather(emulator, getPointer(VECTOR), getInt(VECTOR_LENGTH));
    }

    public int getCapacity() {
        return BlockingSyscallHandler.getCapacity(emulator, getPointer(VECTOR), getInt(VECTOR_LENGTH));
    }

    /**
     * @param size can be more than there is space for
     */
    public void setData(Pointer data, int size) {
        BlockingSyscallHandler.scatter(emulator, getPointer(VECTOR), getInt(VECTOR_LENGTH), data, size);
    }

    /**
     * @return empty without any
     */
    public byte[] getControlData() {
        int length = getInt(CONTROL_LENGTH);
        return length == 0 ? new byte[0] : getControl().getByteArray(0, length);
    }

    /**
     * @return can be null
     */
    public Pointer getControl() {
        return getPointer(CONTROL);
    }

    public Pointer getControlLengthPointer() {
        return pointer.share(getOffset(CONTROL_LENGTH));
    }

    public void setFlags(int flags) {
        pointer.setInt(getOffset(FLAGS), flags);
    }

    /**
     * Only for one of several.
     *
     * @param length how much was sent or received
     */
    public void setLength(int length) {
        pointer.setInt(getOffset(LENGTH), length);
    }

}
