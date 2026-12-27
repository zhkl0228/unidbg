package com.github.unidbg.ios.mach;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.HashMap;
import java.util.Map;

/**
 * The port that stands for a voucher: what the kernel is told of the work that a message is for. A message may carry one
 * in its header.
 */
public final class VoucherPort extends MachPort {

    static final int RECIPE_SIZE = 0x10; // of mach_voucher_attr_recipe_data_t: key, command, previous_voucher, content_size

    private static final int MACH_VOUCHER_ATTR_KEY_ALL = -1;
    private static final int MACH_VOUCHER_ATTR_KEY_BANK = 3;
    private static final int MACH_VOUCHER_ATTR_KEY_PTHPRIORITY = 4;
    private static final int MACH_VOUCHER_ATTR_KEY_USER_DATA = 7;

    private static final int MACH_VOUCHER_ATTR_COPY = 1;
    private static final int MACH_VOUCHER_ATTR_REMOVE = 2;
    private static final int MACH_VOUCHER_ATTR_USER_DATA_STORE = 211;
    private static final int MACH_VOUCHER_ATTR_BANK_CREATE = 610; // whom to charge for the work: the process itself
    private static final int MACH_VOUCHER_ATTR_PTHPRIORITY_CREATE = 710;

    private final Map<Integer, ByteBuffer> attributes; // the content that each key was made with

    private VoucherPort(Map<Integer, ByteBuffer> attributes) {
        super("voucher " + attributes.keySet());
        this.attributes = attributes;
    }

    /**
     * Makes a voucher out of others and of new content, as host_create_mach_voucher does.
     *
     * @throws UnsupportedOperationException for a command that is not known
     */
    static VoucherPort create(byte[] recipes, PortSpace ports) {
        Map<Integer, ByteBuffer> attributes = new HashMap<>();
        ByteBuffer buffer = ByteBuffer.wrap(recipes).order(ByteOrder.LITTLE_ENDIAN);
        while (buffer.hasRemaining()) {
            int key = buffer.getInt();
            int command = buffer.getInt();
            VoucherPort previous = (VoucherPort) ports.getPort(buffer.getInt()); // null for none
            byte[] content = new byte[buffer.getInt()];
            buffer.get(content);
            if (command == MACH_VOUCHER_ATTR_COPY && previous == null) {
                continue; // nothing to copy from
            }
            if (command == MACH_VOUCHER_ATTR_COPY && key == MACH_VOUCHER_ATTR_KEY_ALL) {
                attributes.clear();
                attributes.putAll(previous.attributes);
            } else if (command == MACH_VOUCHER_ATTR_COPY) {
                attributes.remove(key);
                if (previous.attributes.containsKey(key)) {
                    attributes.put(key, previous.attributes.get(key));
                }
            } else if (command == MACH_VOUCHER_ATTR_REMOVE && key != MACH_VOUCHER_ATTR_KEY_ALL && previous == null) {
                attributes.remove(key);
            } else if ((command == MACH_VOUCHER_ATTR_BANK_CREATE && key == MACH_VOUCHER_ATTR_KEY_BANK) ||
                    (command == MACH_VOUCHER_ATTR_PTHPRIORITY_CREATE && key == MACH_VOUCHER_ATTR_KEY_PTHPRIORITY) ||
                    (command == MACH_VOUCHER_ATTR_USER_DATA_STORE && key == MACH_VOUCHER_ATTR_KEY_USER_DATA)) {
                attributes.put(key, ByteBuffer.wrap(content));
            } else {
                throw new UnsupportedOperationException("key=" + key + ", command=" + command + ", previous=" + previous);
            }
        }
        return new VoucherPort(attributes);
    }

    /**
     * The kernel has one voucher for everybody who asks for the same.
     */
    boolean isSame(VoucherPort other) {
        return attributes.equals(other.attributes);
    }

    /**
     * Tells what was put into the voucher, as mach_voucher_extract_attr_recipe does.
     *
     * @return the recipe that makes the same again, empty when the voucher does not have the key
     */
    public byte[] getRecipe(int key) {
        ByteBuffer content = attributes.get(key);
        if (content == null) {
            return new byte[0];
        }
        if (key != MACH_VOUCHER_ATTR_KEY_USER_DATA) {
            throw new UnsupportedOperationException("key=" + key);
        }
        return MachMessage.allocate(RECIPE_SIZE + content.capacity()).putInt(key).putInt(MACH_VOUCHER_ATTR_USER_DATA_STORE).putInt(MACH_PORT_NULL).putInt(content.capacity()).put(content.array()).array();
    }

}
