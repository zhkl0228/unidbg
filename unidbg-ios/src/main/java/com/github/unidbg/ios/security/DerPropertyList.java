package com.github.unidbg.ios.security;

import com.github.unidbg.utils.Inspector;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.time.temporal.ChronoField;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Property lists as Security sends them to securityd, in DER: a dictionary is a set of sequences with a key and a value. The
 * values are Boolean, Long, byte[], String, Instant, List and Map.
 */
final class DerPropertyList {

    private static final int BOOLEAN = 0x1;
    private static final int INTEGER = 0x2;
    private static final int DATA = 0x4; // OCTET STRING
    private static final int STRING = 0xc; // UTF8String
    private static final int DATE = 0x18; // GeneralizedTime
    private static final int ARRAY = 0x30; // SEQUENCE
    private static final int DICTIONARY = 0x31; // SET

    private static final DateTimeFormatter DATE_FORMAT = new DateTimeFormatterBuilder()
            .appendValue(ChronoField.YEAR, 4).appendPattern("MMddHHmmss").appendFraction(ChronoField.MICRO_OF_SECOND, 0, 6, true).appendLiteral('Z').toFormatter();

    private DerPropertyList() {
    }

    static Object decode(byte[] data) {
        ByteBuffer buffer = ByteBuffer.wrap(data);
        Object value = read(buffer);
        if (buffer.hasRemaining()) {
            throw new IllegalStateException(Inspector.inspectString(data, "Property list has " + buffer.remaining() + " bytes more"));
        }
        return value;
    }

    private static Object read(ByteBuffer buffer) {
        int tag = buffer.get();
        byte[] content = new byte[readLength(buffer)];
        buffer.get(content);
        ByteBuffer elements = ByteBuffer.wrap(content);
        switch (tag) {
            case BOOLEAN:
                return content[0] != 0;
            case INTEGER:
                return new BigInteger(content).longValueExact();
            case DATA:
                return content;
            case STRING:
                return new String(content, StandardCharsets.UTF_8);
            case DATE:
                return LocalDateTime.parse(new String(content, StandardCharsets.UTF_8), DATE_FORMAT).toInstant(ZoneOffset.UTC);
            case ARRAY: {
                List<Object> array = new ArrayList<>();
                while (elements.hasRemaining()) {
                    array.add(read(elements));
                }
                return array;
            }
            case DICTIONARY: {
                Map<String, Object> dictionary = new LinkedHashMap<>();
                while (elements.hasRemaining()) {
                    List<?> entry = (List<?>) read(elements);
                    dictionary.put((String) entry.get(0), entry.get(1));
                }
                return dictionary;
            }
            default:
                throw new UnsupportedOperationException(Inspector.inspectString(buffer.array(), "Unknown tag 0x" + Integer.toHexString(tag)));
        }
    }

    private static int readLength(ByteBuffer buffer) {
        int length = buffer.get();
        if (length >= 0) {
            return length;
        }
        int count = length & 0x7f; // of the bytes that have it
        length = 0;
        for (int i = 0; i < count; i++) {
            length = length << 8 | buffer.get() & 0xff;
        }
        return length;
    }

    static byte[] encode(Object value) {
        if (value instanceof Boolean) {
            return encode(BOOLEAN, new byte[]{(byte) ((Boolean) value ? 1 : 0)});
        } else if (value instanceof Long) {
            return encode(INTEGER, BigInteger.valueOf((Long) value).toByteArray());
        } else if (value instanceof byte[]) {
            return encode(DATA, (byte[]) value);
        } else if (value instanceof String) {
            return encode(STRING, ((String) value).getBytes(StandardCharsets.UTF_8));
        } else if (value instanceof Instant) {
            return encode(DATE, DATE_FORMAT.format(((Instant) value).atOffset(ZoneOffset.UTC)).getBytes(StandardCharsets.UTF_8));
        } else if (value instanceof List) {
            List<byte[]> elements = new ArrayList<>();
            ((List<?>) value).forEach(element -> elements.add(encode(element)));
            return encode(ARRAY, elements);
        } else if (value instanceof Map) {
            List<byte[]> entries = new ArrayList<>();
            ((Map<?, ?>) value).forEach((key, element) -> {
                List<byte[]> entry = new ArrayList<>();
                entry.add(encode(key));
                entry.add(encode(element));
                entries.add(encode(ARRAY, entry));
            });
            entries.sort(DerPropertyList::compare);
            return encode(DICTIONARY, entries);
        }
        throw new UnsupportedOperationException("Value for a property list: " + value);
    }

    private static byte[] encode(int tag, List<byte[]> elements) {
        ByteArrayOutputStream content = new ByteArrayOutputStream();
        elements.forEach(element -> content.write(element, 0, element.length));
        return encode(tag, content.toByteArray());
    }

    private static byte[] encode(int tag, byte[] content) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        output.write(tag);
        if (content.length < 0x80) {
            output.write(content.length);
        } else {
            byte[] length = BigInteger.valueOf(content.length).toByteArray();
            int start = length[0] == 0 ? 1 : 0;
            output.write(0x80 | length.length - start);
            output.write(length, start, length.length - start);
        }
        output.write(content, 0, content.length);
        return output.toByteArray();
    }

    /**
     * The order of a set.
     */
    private static int compare(byte[] a, byte[] b) {
        for (int i = 0; i < Math.min(a.length, b.length); i++) {
            if (a[i] != b[i]) {
                return (a[i] & 0xff) - (b[i] & 0xff);
            }
        }
        return a.length - b.length;
    }

}
