package com.github.unidbg.ios;

import com.dd.plist.NSArray;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSNumber;
import com.dd.plist.NSObject;
import com.dd.plist.NSString;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.util.TreeMap;

/**
 * The entitlements of a program in the other form that a code signature has them in, which the kernel gives since iOS 15.
 */
final class DerEntitlements {

    private static final int ENTITLEMENTS = 0x70; // [APPLICATION 16]
    private static final int DICTIONARY = 0xb0; // [CONTEXT 16]
    private static final int SEQUENCE = 0x30;
    private static final int UTF8_STRING = 0x0c;
    private static final int INTEGER = 0x02;
    private static final int BOOLEAN = 0x01;

    private static final byte[] VERSION = {1};

    private DerEntitlements() {
    }

    static byte[] encode(NSDictionary entitlements) {
        ByteArrayOutputStream content = new ByteArrayOutputStream();
        write(content, INTEGER, VERSION);
        write(content, entitlements);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        write(out, ENTITLEMENTS, content.toByteArray());
        return out.toByteArray();
    }

    private static void write(ByteArrayOutputStream out, NSObject value) {
        if (value instanceof NSDictionary) {
            ByteArrayOutputStream content = new ByteArrayOutputStream();
            new TreeMap<>(((NSDictionary) value).getHashMap()).forEach((key, member) -> {
                ByteArrayOutputStream pair = new ByteArrayOutputStream();
                write(pair, UTF8_STRING, key.getBytes(StandardCharsets.UTF_8));
                write(pair, member);
                write(content, SEQUENCE, pair.toByteArray());
            });
            write(out, DICTIONARY, content.toByteArray());
        } else if (value instanceof NSArray) {
            ByteArrayOutputStream content = new ByteArrayOutputStream();
            for (NSObject element : ((NSArray) value).getArray()) {
                write(content, element);
            }
            write(out, SEQUENCE, content.toByteArray());
        } else if (value instanceof NSString) {
            write(out, UTF8_STRING, ((NSString) value).getContent().getBytes(StandardCharsets.UTF_8));
        } else if (value instanceof NSNumber && ((NSNumber) value).isBoolean()) {
            write(out, BOOLEAN, new byte[]{(byte) (((NSNumber) value).boolValue() ? 0xff : 0)});
        } else if (value instanceof NSNumber && ((NSNumber) value).isInteger()) {
            write(out, INTEGER, BigInteger.valueOf(((NSNumber) value).longValue()).toByteArray());
        } else {
            throw new UnsupportedOperationException("An entitlement is of the unknown type " + value.getClass() + ": " + value.toXMLPropertyList());
        }
    }

    private static void write(ByteArrayOutputStream out, int tag, byte[] content) {
        out.write(tag);
        if (content.length < 0x80) {
            out.write(content.length);
        } else {
            byte[] length = BigInteger.valueOf(content.length).toByteArray();
            int skip = length[0] == 0 ? 1 : 0; // that of its sign
            out.write(0x80 | length.length - skip);
            out.write(length, skip, length.length - skip);
        }
        out.write(content, 0, content.length);
    }

}
