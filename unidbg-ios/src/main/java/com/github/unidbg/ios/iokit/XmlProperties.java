package com.github.unidbg.ios.iokit;

import com.dd.plist.NSArray;
import com.dd.plist.NSData;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSNumber;
import com.dd.plist.NSObject;
import com.dd.plist.NSString;
import com.dd.plist.PropertyListParser;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

/**
 * What IOKit and the kernel of iOS 7 have properties in, OSSerialize.cpp: the XML of a property list without what is around it, and
 * numbers have their size. Later systems have {@link BinaryProperties}.
 */
public final class XmlProperties {

    private XmlProperties() {
    }

    /**
     * @return with a 0 at the end
     */
    public static byte[] write(NSObject properties) {
        StringBuilder out = new StringBuilder();
        write(out, properties);
        return out.append('\0').toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void write(StringBuilder out, NSObject value) {
        if (value instanceof NSDictionary) {
            out.append("<dict>");
            for (Map.Entry<String, NSObject> entry : ((NSDictionary) value).entrySet()) {
                writeText(out, "key", entry.getKey());
                write(out, entry.getValue());
            }
            out.append("</dict>");
        } else if (value instanceof NSArray) {
            out.append("<array>");
            for (NSObject element : ((NSArray) value).getArray()) {
                write(out, element);
            }
            out.append("</array>");
        } else if (value instanceof NSString) {
            writeText(out, "string", value.toString());
        } else if (value instanceof NSData) {
            writeText(out, "data", Base64.getEncoder().encodeToString(((NSData) value).bytes()));
        } else if (value instanceof NSNumber && ((NSNumber) value).isBoolean()) {
            out.append(((NSNumber) value).boolValue() ? "<true/>" : "<false/>");
        } else if (value instanceof NSNumber && ((NSNumber) value).isInteger()) {
            long number = ((NSNumber) value).longValue();
            int bits = BinaryProperties.getBits(number);
            out.append("<integer size=\"").append(bits).append("\">0x").append(bits == 32 ? Integer.toHexString((int) number) : Long.toHexString(number)).append("</integer>");
        } else {
            throw new UnsupportedOperationException("The kernel has no such property: " + value.getClass() + " " + value);
        }
    }

    private static void writeText(StringBuilder out, String tag, String text) {
        out.append('<').append(tag).append('>');
        out.append(text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"));
        out.append("</").append(tag).append('>');
    }

    public static NSObject read(byte[] properties) {
        String text = new String(properties, StandardCharsets.UTF_8).replace("\0", "");
        if (text.contains(" IDREF=")) { // the same value again, which would be read as one without a content
            throw new UnsupportedOperationException("properties=" + text);
        }
        try {
            return PropertyListParser.parse(("<plist version=\"1.0\">" + text + "</plist>").getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("properties=" + text, e);
        }
    }

}
