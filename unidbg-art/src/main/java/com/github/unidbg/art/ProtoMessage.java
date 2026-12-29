package com.github.unidbg.art;

import org.apache.commons.codec.binary.Hex;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

/**
 * A message in the format of Protocol Buffers, which modules of the system have their descriptions in.
 */
final class ProtoMessage {

    private static final int VARINT = 0, LENGTH_DELIMITED = 2;

    private static final class Field {
        final int number;
        final long value;
        final byte[] content; // null for a number

        Field(int number, long value, byte[] content) {
            this.number = number;
            this.value = value;
            this.content = content;
        }
    }

    private final byte[] data;
    private int position;
    private final List<Field> fields = new ArrayList<>();

    ProtoMessage(byte[] data) {
        this.data = data;
        while (position < data.length) {
            int start = position, tag = (int) readVarint(), type = tag & 7;
            switch (type) {
                case VARINT:
                    fields.add(new Field(tag >>> 3, readVarint(), null));
                    break;
                case LENGTH_DELIMITED:
                    int length = (int) readVarint();
                    fields.add(new Field(tag >>> 3, 0, Arrays.copyOfRange(data, position, position + length)));
                    position += length;
                    break;
                default:
                    throw new IllegalArgumentException("Unknown type " + type + " of the field at " + start + " in " + Hex.encodeHexString(data));
            }
        }
    }

    private long readVarint() {
        long value = 0;
        for (int shift = 0; ; shift += 7) {
            byte b = data[position++];
            value |= (long) (b & 0x7f) << shift;
            if (b >= 0) {
                return value;
            }
        }
    }

    /**
     * @return all values of the field, as many as there are
     */
    private List<Field> find(int number) {
        return fields.stream().filter(field -> field.number == number).collect(Collectors.toList());
    }

    long getNumber(int number) {
        return find(number).get(0).value;
    }

    String getString(int number) {
        return getStrings(number).get(0);
    }

    List<String> getStrings(int number) {
        return find(number).stream().map(field -> new String(field.content, StandardCharsets.UTF_8)).collect(Collectors.toList());
    }

    List<ProtoMessage> getMessages(int number) {
        return find(number).stream().map(field -> new ProtoMessage(field.content)).collect(Collectors.toList());
    }

}
