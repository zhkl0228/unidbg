package com.github.unidbg.file.ios;

import com.github.unidbg.ios.struct.attr.AttributeSet;
import com.github.unidbg.pointer.UnidbgStructure;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * What getattrlist gives: how long it is, the attributes in the order that the kernel has them in, and after all of them the
 * strings that some of them are.
 */
final class AttributeBuffer {

    private static final int RETURNED_ATTRIBUTES = 4; // where they are, right after the length

    private final ByteBuffer attributes = ByteBuffer.allocate(0x400).order(ByteOrder.LITTLE_ENDIAN);
    private final ByteArrayOutputStream strings = new ByteArrayOutputStream();
    private final Map<Integer, Integer> references = new LinkedHashMap<>(); // where one is, and where its string begins

    private final boolean is64Bit;

    AttributeBuffer(boolean is64Bit) {
        this.is64Bit = is64Bit;
        attributes.putInt(0); // the length
    }

    /**
     * Leaves room for what {@link #setReturnedAttributes(int[])} gives.
     */
    void addReturnedAttributes() {
        attributes.position(RETURNED_ATTRIBUTES + UnidbgStructure.calculateSize(AttributeSet.class));
    }

    /**
     * @param groups the bits of an attribute_set_t
     */
    void setReturnedAttributes(int[] groups) {
        for (int i = 0; i < groups.length; i++) {
            attributes.putInt(RETURNED_ATTRIBUTES + i * 4, groups[i]);
        }
    }

    void addInt(int value) {
        attributes.putInt(value);
    }

    /**
     * It is not aligned to more than four bytes.
     */
    void addLong(long value) {
        attributes.putLong(value);
    }

    void addBytes(byte[] data) {
        attributes.put(data);
    }

    void addTime(FileTime time) {
        Instant instant = time.toInstant();
        if (is64Bit) {
            attributes.putLong(instant.getEpochSecond()).putLong(instant.getNano());
        } else {
            attributes.putInt((int) instant.getEpochSecond()).putInt(instant.getNano());
        }
    }

    void addString(String string) {
        addReference((string + '\0').getBytes(StandardCharsets.UTF_8));
    }

    /**
     * For something of variable length that the file does not have.
     */
    void addEmptyReference() {
        addReference(new byte[0]);
    }

    private void addReference(byte[] data) {
        references.put(attributes.position(), strings.size());
        attributes.putInt(0).putInt(data.length);
        strings.write(data, 0, data.length);
        while (strings.size() % 4 != 0) {
            strings.write(0);
        }
    }

    byte[] toByteArray() {
        int size = attributes.position();
        for (Map.Entry<Integer, Integer> entry : references.entrySet()) {
            attributes.putInt(entry.getKey(), size + entry.getValue() - entry.getKey());
        }
        attributes.putInt(0, size + strings.size());
        ByteBuffer buffer = ByteBuffer.allocate(size + strings.size());
        buffer.put(attributes.array(), 0, size).put(strings.toByteArray());
        return buffer.array();
    }

}
