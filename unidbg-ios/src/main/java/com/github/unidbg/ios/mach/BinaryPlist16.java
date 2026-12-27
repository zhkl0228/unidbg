package com.github.unidbg.ios.mach;

import com.github.unidbg.utils.Inspector;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * How Foundation writes what goes through an NSXPCConnection. A value has a byte with its kind and size before it,
 * and a container the offset of its last byte. An object is a dictionary with the name of its class as {@link #CLASS}. A value
 * may have null for its key: those are a list under {@link #WITHOUT_KEY}.
 * <p>Since iOS 14 it has another name, and a text or an object that comes again is the offset of the first one.
 */
final class BinaryPlist16 {

    static final String CLASS = "$class";
    static final String WITHOUT_KEY = null;

    /**
     * A text that is not an object, as all keys and the names of classes are. When it is read, it is a String as well.
     */
    static final class CString {

        private final String text;

        CString(String text) {
            this.text = text;
        }
    }

    enum Format {

        BPLIST_16("bplist16"), BPLIST_17("bplist17");

        private final byte[] magic;

        Format(String magic) {
            this.magic = magic.getBytes(StandardCharsets.US_ASCII);
        }

        static Format of(byte[] data) {
            byte[] magic = Arrays.copyOf(data, BPLIST_16.magic.length);
            return Arrays.stream(values()).filter(format -> Arrays.equals(magic, format.magic)).findFirst().orElseThrow(() -> new UnsupportedOperationException(Inspector.inspectString(data, "Unknown format of a property list")));
        }
    }

    /**
     * The upper half of the byte before a value.
     */
    private static final int INTEGER = 0x1; // the lower half is its size, as it is for a real number
    private static final int REAL = 0x2;
    private static final int DATA = 0x4; // the lower half is the length, as it is for the texts
    private static final int UTF_16 = 0x6;
    private static final int ASCII = 0x7; // the length has the zero at the end
    private static final int REFERENCE = 0x8; // the lower half is the size of the offset
    private static final int ARRAY = 0xa;
    private static final int TRUE = 0xb;
    private static final int FALSE = 0xc;
    private static final int DICTIONARY = 0xd;
    private static final int NULL = 0xe;
    private static final int UNSIGNED = 0xf; // integer with 8 bytes

    private static final int LONG_LENGTH = 0xf; // which follows as an integer

    private BinaryPlist16() {
    }

    /**
     * @return Boolean, byte[], Double, List, Long, Map, String or null
     */
    static Object read(byte[] data) {
        ByteBuffer buffer = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        buffer.position(Format.of(data).magic.length);
        Object value = readValue(buffer);
        if (buffer.hasRemaining()) {
            throw new IllegalStateException(Inspector.inspectString(data, "Property list has " + buffer.remaining() + " bytes more"));
        }
        return value;
    }

    private static Object readValue(ByteBuffer buffer) {
        int marker = buffer.get() & 0xff, low = marker & 0xf;
        switch (marker >> 4) {
            case INTEGER:
                return readInteger(buffer, low);
            case REAL:
                return low == 2 ? (double) buffer.getFloat() : buffer.getDouble();
            case DATA:
                return readBytes(buffer, readLength(buffer, low));
            case UTF_16:
                return new String(readBytes(buffer, readLength(buffer, low) * 2), StandardCharsets.UTF_16LE);
            case ASCII: {
                byte[] text = readBytes(buffer, readLength(buffer, low));
                return new String(text, 0, text.length - 1, StandardCharsets.US_ASCII);
            }
            case REFERENCE: {
                ByteBuffer first = buffer.duplicate().order(ByteOrder.LITTLE_ENDIAN);
                first.position((int) readInteger(buffer, low));
                return readValue(first);
            }
            case ARRAY: {
                int end = (int) buffer.getLong();
                List<Object> array = new ArrayList<>();
                while (buffer.position() <= end) {
                    array.add(readValue(buffer));
                }
                return array;
            }
            case TRUE:
                return true;
            case FALSE:
                return false;
            case DICTIONARY: {
                int end = (int) buffer.getLong();
                Map<String, Object> dictionary = new LinkedHashMap<>();
                List<Object> withoutKey = new ArrayList<>();
                while (buffer.position() <= end) {
                    String key = (String) readValue(buffer);
                    Object value = readValue(buffer);
                    if (key == null) {
                        withoutKey.add(value);
                    } else {
                        dictionary.put(key, value);
                    }
                }
                if (!withoutKey.isEmpty()) {
                    dictionary.put(WITHOUT_KEY, withoutKey);
                }
                return dictionary;
            }
            case NULL:
                return null;
            case UNSIGNED:
                return readInteger(buffer, low);
            default:
                throw new UnsupportedOperationException(Inspector.inspectString(buffer.array(), "Unknown kind 0x" + Integer.toHexString(marker) + " at " + (buffer.position() - 1)));
        }
    }

    private static long readInteger(ByteBuffer buffer, int size) {
        switch (size) {
            case 1:
                return buffer.get() & 0xff;
            case 2:
                return buffer.getShort() & 0xffff;
            case 4:
                return buffer.getInt() & 0xffffffffL;
            case 8:
                return buffer.getLong();
            default:
                throw new UnsupportedOperationException(Inspector.inspectString(buffer.array(), "Unknown size " + size + " of an integer at " + buffer.position()));
        }
    }

    private static int readLength(ByteBuffer buffer, int low) {
        return low == LONG_LENGTH ? ((Long) readValue(buffer)).intValue() : low;
    }

    private static byte[] readBytes(ByteBuffer buffer, int size) {
        byte[] data = new byte[size];
        buffer.get(data);
        return data;
    }

    /**
     * @param value Boolean, byte[], CString, Double, Integer, List, Long, Map, String or null
     */
    static byte[] write(Format format, Object value) {
        Writer writer = new Writer(0);
        writer.write(format.magic, 0, format.magic.length);
        writer.writeValue(value);
        return writer.toByteArray();
    }

    private static class Writer extends ByteArrayOutputStream {

        private final int start; // in the property list

        Writer(int start) {
            this.start = start;
        }

        private void writeBytes(int kind, int length, byte[] data) {
            if (length < LONG_LENGTH) {
                write(kind << 4 | length);
            } else {
                write(kind << 4 | LONG_LENGTH);
                writeInteger(length);
            }
            write(data, 0, data.length);
        }

        private void writeInteger(long value) {
            int size = value < 0 || value > 0xffffffffL ? 8 : value > 0xffff ? 4 : value > 0xff ? 2 : 1;
            write(INTEGER << 4 | size);
            write(MachMessage.allocate(8).putLong(value).array(), 0, size);
        }

        private void writeText(String text) {
            writeBytes(UTF_16, text.length(), text.getBytes(StandardCharsets.UTF_16LE));
        }

        private void writeCString(String value) {
            byte[] text = (value + '\0').getBytes(StandardCharsets.US_ASCII);
            writeBytes(ASCII, text.length, text);
        }

        private Writer startContainer() {
            return new Writer(start + size() + 9);
        }

        private void writeContainer(int kind, Writer content) {
            write(kind << 4);
            write(MachMessage.allocate(8).putLong(content.start + content.size() - 1).array(), 0, 8);
            write(content.toByteArray(), 0, content.size());
        }

        private void writeEntry(String key, Object value) {
            if (key == null) {
                for (Object element : (List<?>) value) {
                    writeValue(null);
                    writeValue(element);
                }
            } else {
                writeCString(key);
                writeValue(CLASS.equals(key) ? new CString((String) value) : value);
            }
        }

        void writeValue(Object value) {
            if (value == null) {
                write(NULL << 4);
            } else if (value instanceof Boolean) {
                write(((Boolean) value ? TRUE : FALSE) << 4);
            } else if (value instanceof Integer || value instanceof Long) {
                writeInteger(((Number) value).longValue());
            } else if (value instanceof Double) {
                write(REAL << 4 | 3);
                write(MachMessage.allocate(8).putDouble((Double) value).array(), 0, 8);
            } else if (value instanceof byte[]) {
                writeBytes(DATA, ((byte[]) value).length, (byte[]) value);
            } else if (value instanceof String) {
                writeText((String) value);
            } else if (value instanceof CString) {
                writeCString(((CString) value).text);
            } else if (value instanceof List) {
                Writer content = startContainer();
                ((List<?>) value).forEach(content::writeValue);
                writeContainer(ARRAY, content);
            } else if (value instanceof Map) {
                Writer content = startContainer();
                ((Map<?, ?>) value).forEach((key, element) -> content.writeEntry((String) key, element));
                writeContainer(DICTIONARY, content);
            } else {
                throw new UnsupportedOperationException("Value for a property list: " + value);
            }
        }
    }

}
