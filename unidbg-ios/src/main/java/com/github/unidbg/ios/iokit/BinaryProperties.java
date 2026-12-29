package com.github.unidbg.ios.iokit;

import com.dd.plist.NSArray;
import com.dd.plist.NSData;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSNumber;
import com.dd.plist.NSObject;
import com.dd.plist.NSSet;
import com.dd.plist.NSString;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * What IOKit and the kernel have properties in since iOS 8, OSSerializeBinary.cpp: each value has a word before it with its
 * type and its size, and the last one of a collection is marked.
 */
public final class BinaryProperties {

    private static final int SIGNATURE = 0xd3;

    private static final int DICTIONARY = 1;
    private static final int ARRAY = 2;
    private static final int SET = 3;
    private static final int NUMBER = 4; // the size is in bits
    private static final int SYMBOL = 8; // a string with a 0 behind it
    private static final int STRING = 9;
    private static final int DATA = 10;
    private static final int BOOLEAN = 11; // the size is the value
    private static final int OBJECT = 12; // the size is the index of one that was there before

    private static final int LAST = 0x80000000;

    private BinaryProperties() {
    }

    public static byte[] write(NSObject properties) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeWord(out, SIGNATURE);
        write(out, properties, LAST);
        return out.toByteArray();
    }

    private static void write(ByteArrayOutputStream out, NSObject value, int last) {
        if (value instanceof NSDictionary) {
            NSDictionary dictionary = (NSDictionary) value;
            writeKey(out, DICTIONARY, dictionary.count(), last);
            int left = dictionary.count();
            for (Map.Entry<String, NSObject> entry : dictionary.entrySet()) {
                writeContent(out, SYMBOL, Arrays.copyOf(getBytes(entry.getKey()), getBytes(entry.getKey()).length + 1), 0);
                write(out, entry.getValue(), --left == 0 ? LAST : 0);
            }
        } else if (value instanceof NSArray || value instanceof NSSet) {
            NSObject[] values = value instanceof NSSet ? ((NSSet) value).allObjects() : ((NSArray) value).getArray();
            writeKey(out, value instanceof NSSet ? SET : ARRAY, values.length, last);
            for (int i = 0; i < values.length; i++) {
                write(out, values[i], i == values.length - 1 ? LAST : 0);
            }
        } else if (value instanceof NSString) {
            writeContent(out, STRING, getBytes(value.toString()), last);
        } else if (value instanceof NSData) {
            writeContent(out, DATA, ((NSData) value).bytes(), last);
        } else if (value instanceof NSNumber && ((NSNumber) value).isBoolean()) {
            writeKey(out, BOOLEAN, ((NSNumber) value).boolValue() ? 1 : 0, last);
        } else if (value instanceof NSNumber && ((NSNumber) value).isInteger()) {
            long number = ((NSNumber) value).longValue();
            writeKey(out, NUMBER, getBits(number), last);
            writeWord(out, (int) number);
            writeWord(out, (int) (number >> 32));
        } else {
            throw new UnsupportedOperationException("The kernel has no such property: " + value.getClass() + " " + value);
        }
    }

    /**
     * @return how many bits a number of the registry has, which ioreg does not tell
     */
    public static int getBits(long number) {
        return number == (int) number ? 32 : 64;
    }

    private static byte[] getBytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private static void writeWord(ByteArrayOutputStream out, int word) {
        for (int shift = 0; shift < 32; shift += 8) {
            out.write(word >> shift);
        }
    }

    private static void writeKey(ByteArrayOutputStream out, int type, int size, int last) {
        writeWord(out, last | type << 24 | size);
    }

    private static void writeContent(ByteArrayOutputStream out, int type, byte[] content, int last) {
        writeKey(out, type, content.length, last);
        out.write(content, 0, content.length);
        while (out.size() % 4 != 0) {
            out.write(0);
        }
    }

    public static NSObject read(byte[] properties) {
        ByteBuffer buffer = ByteBuffer.wrap(properties).order(ByteOrder.LITTLE_ENDIAN);
        int signature = buffer.getInt();
        if (signature != SIGNATURE) {
            throw new UnsupportedOperationException("signature=0x" + Integer.toHexString(signature) + ", properties=" + new String(properties, StandardCharsets.UTF_8));
        }
        return read(buffer, new ArrayList<>());
    }

    /**
     * @param objects those that were read before, which a later one can be again
     */
    private static NSObject read(ByteBuffer buffer, List<NSObject> objects) {
        int key = buffer.getInt();
        int type = key >> 24 & 0x7f;
        int size = key & 0xffffff;
        switch (type) {
            case DICTIONARY: {
                NSDictionary dictionary = new NSDictionary();
                objects.add(dictionary);
                for (int i = 0; i < size; i++) {
                    String name = read(buffer, objects).toString();
                    dictionary.put(name, read(buffer, objects));
                }
                return dictionary;
            }
            case ARRAY: {
                NSArray array = new NSArray(size);
                objects.add(array);
                for (int i = 0; i < size; i++) {
                    array.setValue(i, read(buffer, objects));
                }
                return array;
            }
            case SET: {
                NSSet set = new NSSet();
                objects.add(set);
                for (int i = 0; i < size; i++) {
                    set.addObject(read(buffer, objects));
                }
                return set;
            }
            case NUMBER: {
                long number = buffer.getLong();
                return add(objects, new NSNumber(size == 32 ? (int) number : number));
            }
            case SYMBOL:
                return add(objects, new NSString(new String(readContent(buffer, size), 0, size - 1, StandardCharsets.UTF_8)));
            case STRING:
                return add(objects, new NSString(new String(readContent(buffer, size), StandardCharsets.UTF_8)));
            case DATA:
                return add(objects, new NSData(readContent(buffer, size)));
            case BOOLEAN:
                return add(objects, new NSNumber(size != 0));
            case OBJECT:
                return objects.get(size);
            default:
                throw new UnsupportedOperationException("type=" + type + ", offset=" + (buffer.position() - 4) + ", properties=" + Arrays.toString(buffer.array()));
        }
    }

    private static NSObject add(List<NSObject> objects, NSObject object) {
        objects.add(object);
        return object;
    }

    private static byte[] readContent(ByteBuffer buffer, int size) {
        byte[] content = new byte[size];
        buffer.get(content);
        buffer.position((buffer.position() + 3) & -4);
        return content;
    }

}
