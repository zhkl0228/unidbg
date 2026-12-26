package com.github.unidbg.ios.mach;

import com.github.unidbg.utils.Inspector;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * How libxpc writes a dictionary into a message: each value has its type before it, and takes a multiple of 4 bytes.
 */
final class XpcDictionary {

    private static final int MAGIC = 0x58504321; // !CPX
    private static final int VERSION = 4;

    private static final int BOOLEAN = 0x2000;
    private static final int INT64 = 0x3000;
    private static final int UINT64 = 0x4000;
    private static final int DOUBLE = 0x5000;
    private static final int DATA = 0x8000;
    private static final int STRING = 0x9000;
    private static final int ARRAY = 0xe000;
    private static final int DICTIONARY = 0xf000;

    private XpcDictionary() {
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> parse(byte[] message) {
        ByteBuffer buffer = ByteBuffer.wrap(message).order(ByteOrder.LITTLE_ENDIAN);
        if (buffer.getInt() != MAGIC || buffer.getInt() != VERSION) {
            throw new UnsupportedOperationException(Inspector.inspectString(message, "Unknown format of an XPC message"));
        }
        Map<String, Object> dictionary = (Map<String, Object>) read(buffer);
        if (buffer.hasRemaining()) {
            throw new IllegalStateException(Inspector.inspectString(message, "XPC message has " + buffer.remaining() + " bytes more"));
        }
        return dictionary;
    }

    private static Object read(ByteBuffer buffer) {
        int type = buffer.getInt();
        switch (type) {
            case BOOLEAN:
                return buffer.getInt() != 0;
            case INT64:
            case UINT64:
                return buffer.getLong();
            case DOUBLE:
                return buffer.getDouble();
            case DATA:
                return readBytes(buffer, buffer.getInt());
            case STRING: {
                int size = buffer.getInt();
                return new String(readBytes(buffer, size), 0, size - 1, StandardCharsets.UTF_8);
            }
            case ARRAY: {
                int end = buffer.getInt() + buffer.position();
                int count = buffer.getInt();
                List<Object> array = new ArrayList<>();
                for (int i = 0; i < count; i++) {
                    array.add(read(buffer));
                }
                checkEnd(buffer, end);
                return array;
            }
            case DICTIONARY: {
                int end = buffer.getInt() + buffer.position();
                int count = buffer.getInt();
                Map<String, Object> dictionary = new LinkedHashMap<>();
                for (int i = 0; i < count; i++) {
                    String key = readKey(buffer);
                    dictionary.put(key, read(buffer));
                }
                checkEnd(buffer, end);
                return dictionary;
            }
            default:
                throw new UnsupportedOperationException(Inspector.inspectString(buffer.array(), "Unknown type 0x" + Integer.toHexString(type) + " at " + (buffer.position() - 4)));
        }
    }

    private static void checkEnd(ByteBuffer buffer, int end) {
        if (buffer.position() != end) {
            throw new IllegalStateException(Inspector.inspectString(buffer.array(), "Container ends at " + buffer.position() + ", not at " + end));
        }
    }

    private static byte[] readBytes(ByteBuffer buffer, int size) {
        byte[] data = new byte[size];
        buffer.get(data);
        align(buffer);
        return data;
    }

    private static String readKey(ByteBuffer buffer) {
        ByteArrayOutputStream key = new ByteArrayOutputStream();
        byte b;
        while ((b = buffer.get()) != 0) {
            key.write(b);
        }
        align(buffer);
        return new String(key.toByteArray(), StandardCharsets.UTF_8);
    }

    private static void align(ByteBuffer buffer) {
        buffer.position((buffer.position() + 3) & -4);
    }

    static byte[] serialize(Map<String, Object> dictionary) {
        Writer writer = new Writer();
        writer.putInt(MAGIC);
        writer.putInt(VERSION);
        writer.write(dictionary);
        return writer.toByteArray();
    }

    private static class Writer extends ByteArrayOutputStream {

        void putInt(int value) {
            putBytes(MachMessage.allocate(4).putInt(value).array());
        }

        private void putLong(long value) {
            putBytes(MachMessage.allocate(8).putLong(value).array());
        }

        private void putBytes(byte[] data) {
            write(data, 0, data.length);
            while (size() % 4 != 0) {
                write(0);
            }
        }

        private void putContainer(int type, int count, Writer content) {
            putInt(type);
            putInt(content.size() + 4);
            putInt(count);
            putBytes(content.toByteArray());
        }

        private static byte[] toBytes(String text) {
            return (text + '\0').getBytes(StandardCharsets.UTF_8);
        }

        void write(Object value) {
            if (value instanceof Boolean) {
                putInt(BOOLEAN);
                putInt((Boolean) value ? 1 : 0);
            } else if (value instanceof Long) {
                putInt(INT64);
                putLong((Long) value);
            } else if (value instanceof byte[]) {
                byte[] data = (byte[]) value;
                putInt(DATA);
                putInt(data.length);
                putBytes(data);
            } else if (value instanceof String) {
                byte[] text = toBytes((String) value);
                putInt(STRING);
                putInt(text.length);
                putBytes(text);
            } else if (value instanceof List) {
                Writer content = new Writer();
                ((List<?>) value).forEach(content::write);
                putContainer(ARRAY, ((List<?>) value).size(), content);
            } else if (value instanceof Map) {
                Writer content = new Writer();
                ((Map<?, ?>) value).forEach((key, element) -> {
                    content.putBytes(toBytes((String) key));
                    content.write(element);
                });
                putContainer(DICTIONARY, ((Map<?, ?>) value).size(), content);
            } else {
                throw new UnsupportedOperationException("Value for an XPC message: " + value);
            }
        }
    }

}
