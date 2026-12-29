package com.github.unidbg.ios.mach;

import com.github.unidbg.utils.Inspector;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * How libxpc writes a dictionary into a message: each value has its type before it, and takes a multiple of 4 bytes.
 */
final class XpcDictionary {

    /**
     * What comes first in a message: the magic, and the version. All the rest is the same.
     */
    enum Format {

        IOS_7(0x58504321, 4), // !CPX
        IOS_10(0x58504321, 5),
        IOS_11(0x40585043, 5); // CPX@

        final int magic, version;

        Format(int magic, int version) {
            this.magic = magic;
            this.version = version;
        }

        private static Format read(ByteBuffer buffer) {
            int magic = buffer.getInt(), version = buffer.getInt();
            for (Format format : values()) {
                if (magic == format.magic && version == format.version) {
                    return format;
                }
            }
            throw new UnsupportedOperationException(Inspector.inspectString(buffer.array(), "Unknown format of an XPC message"));
        }

        /**
         * @return the format of a message, for a reply to it
         */
        static Format of(MachMessage message) {
            return read(isLarge(message) ? getMemory(message) : message.getContent());
        }
    }

    /**
     * @return whether the dictionary is in pages of memory, for which the message only has a descriptor
     */
    private static boolean isLarge(MachMessage message) {
        return !message.getContent().hasRemaining();
    }

    private static ByteBuffer getMemory(MachMessage message) {
        return ByteBuffer.wrap(message.getMemory(0)).order(ByteOrder.LITTLE_ENDIAN);
    }

    private static final int NULL = 0x1000; // only the type
    private static final int BOOLEAN = 0x2000;
    private static final int INT64 = 0x3000;
    private static final int UINT64 = 0x4000;
    private static final int DOUBLE = 0x5000;
    private static final int DATE = 0x7000; // nanoseconds since 1970
    private static final int DATA = 0x8000;
    private static final int INLINE_SIZE = 0x4000; // larger data is memory to map, whose port goes with the message
    private static final int STRING = 0x9000;
    private static final int UUID = 0xa000;
    private static final int MACH_SEND = 0xd000;
    private static final int ARRAY = 0xe000;
    private static final int DICTIONARY = 0xf000;
    private static final int ENDPOINT = 0x12000; // a right that a connection can be made with

    private XpcDictionary() {
    }

    /**
     * An integer without a sign, which libxpc does not take for one that has it.
     */
    static final class Unsigned {

        final long value;

        Unsigned(long value) {
            this.value = value;
        }
    }

    /**
     * @return the dictionary, whose values may be rights to ports: those belong to the caller
     */
    @SuppressWarnings("unchecked")
    static Map<String, Object> parse(MachMessage message) {
        boolean large = isLarge(message);
        ByteBuffer buffer = large ? getMemory(message) : message.getContent();
        Format.read(buffer);
        Iterator<MessageDescriptor> descriptors = message.descriptors.listIterator(large ? 1 : 0);
        Map<String, Object> dictionary = (Map<String, Object>) read(buffer, descriptors);
        if (!large && buffer.hasRemaining() || descriptors.hasNext()) {
            throw new IllegalStateException(Inspector.inspectString(message.body, "XPC message has " + buffer.remaining() + " bytes more"));
        }
        return dictionary;
    }

    /**
     * @param descriptors which the values that are not in the bytes take, one after the other
     */
    private static Object read(ByteBuffer buffer, Iterator<MessageDescriptor> descriptors) {
        int type = buffer.getInt();
        switch (type) {
            case NULL:
                return null;
            case BOOLEAN:
                return buffer.getInt() != 0;
            case INT64:
            case UINT64:
                return buffer.getLong();
            case DOUBLE:
                return buffer.getDouble();
            case DATE:
                return Instant.ofEpochSecond(0, buffer.getLong());
            case DATA:
                return readBytes(buffer, buffer.getInt());
            case STRING: {
                int size = buffer.getInt();
                return new String(readBytes(buffer, size), 0, size - 1, StandardCharsets.UTF_8);
            }
            case UUID:
                return readUUID(buffer);
            case MACH_SEND:
            case ENDPOINT:
                return ((MessageDescriptor.Right) descriptors.next()).getRight();
            case ARRAY: {
                int end = buffer.getInt() + buffer.position();
                int count = buffer.getInt();
                List<Object> array = new ArrayList<>();
                for (int i = 0; i < count; i++) {
                    array.add(read(buffer, descriptors));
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
                    dictionary.put(key, read(buffer, descriptors));
                }
                checkEnd(buffer, end);
                return dictionary;
            }
            default:
                throw new UnsupportedOperationException(Inspector.inspectString(buffer.array(), "Unknown type 0x" + Integer.toHexString(type) + " at " + (buffer.position() - 4)));
        }
    }

    private static UUID readUUID(ByteBuffer buffer) {
        return new UUID(Long.reverseBytes(buffer.getLong()), Long.reverseBytes(buffer.getLong()));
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

    /**
     * @return the message with a dictionary, which may have rights to ports among its values
     */
    static MachMessage createMessage(Format format, int id, PortRight destination, Map<String, Object> dictionary, int[] sender) {
        return createMessage(format, id, destination, PortRight.NONE, dictionary, sender);
    }

    /**
     * @param reply where the answer goes, {@link PortRight#NONE} for a message that wants none
     */
    static MachMessage createMessage(Format format, int id, PortRight destination, PortRight reply, Map<String, Object> dictionary, int[] sender) {
        Writer writer = new Writer();
        writer.putInt(format.magic);
        writer.putInt(format.version);
        writer.write(dictionary);
        int count = writer.rights.size();
        if (count == 0) {
            return new MachMessage(id, 0, false, destination, reply, PortRight.NONE, writer.toByteArray(), Collections.emptyList(), sender);
        }
        ByteBuffer body = MachMessage.allocate(4 + count * MessageDescriptor.Right.SIZE + writer.size()).putInt(count);
        List<MessageDescriptor> descriptors = new ArrayList<>();
        for (PortRight right : writer.rights) {
            descriptors.add(new MessageDescriptor.Right(body.position(), right));
            body.position(body.position() + MessageDescriptor.Right.SIZE);
        }
        body.put(writer.toByteArray());
        return new MachMessage(id, 0, true, destination, reply, PortRight.NONE, body.array(), descriptors, sender);
    }

    private static class Writer extends ByteArrayOutputStream {

        private final List<PortRight> rights; // which go into descriptors, in this order

        Writer() {
            this(new ArrayList<>());
        }

        private Writer(List<PortRight> rights) {
            this.rights = rights;
        }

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
            } else if (value instanceof Unsigned) {
                putInt(UINT64);
                putLong(((Unsigned) value).value);
            } else if (value instanceof Double) {
                putInt(DOUBLE);
                putLong(Double.doubleToLongBits((Double) value));
            } else if (value instanceof PortRight) {
                putInt(MACH_SEND);
                rights.add((PortRight) value);
            } else if (value instanceof byte[]) {
                byte[] data = (byte[]) value;
                putInt(DATA);
                putInt(data.length);
                if (data.length > INLINE_SIZE) {
                    rights.add(new MemoryEntry(data).makeSend());
                } else {
                    putBytes(data);
                }
            } else if (value instanceof String) {
                byte[] text = toBytes((String) value);
                putInt(STRING);
                putInt(text.length);
                putBytes(text);
            } else if (value instanceof List) {
                Writer content = new Writer(rights);
                ((List<?>) value).forEach(content::write);
                putContainer(ARRAY, ((List<?>) value).size(), content);
            } else if (value instanceof Map) {
                Writer content = new Writer(rights);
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
