package com.github.unidbg.ios.mach;

import com.dd.plist.BinaryPropertyListWriter;
import com.dd.plist.NSArray;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSObject;
import com.dd.plist.UID;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;

/**
 * What NSKeyedArchiver makes of one object.
 */
final class KeyedArchive {

    private static final int VERSION = 100000;
    private static final int RECT = 3; // the kind of an NSValue

    private final List<NSObject> objects = new ArrayList<>();

    private KeyedArchive() {
        add("$null");
    }

    /**
     * @return an NSValue
     */
    static byte[] ofRect(int width, int height) {
        KeyedArchive archive = new KeyedArchive();
        NSDictionary value = new NSDictionary();
        value.put("NS.special", RECT);
        value.put("NS.rectval", archive.add("{{0, 0}, {" + width + ", " + height + "}}"));
        value.put("$class", archive.addClass("NSValue"));
        return archive.write(value);
    }

    /**
     * @param numbers strings and numbers
     */
    static byte[] ofDictionary(Map<String, Object> numbers) {
        KeyedArchive archive = new KeyedArchive();
        NSDictionary dictionary = new NSDictionary();
        dictionary.put("NS.keys", archive.addAll(numbers.keySet()));
        dictionary.put("NS.objects", archive.addAll(numbers.values()));
        dictionary.put("$class", archive.addClass("NSDictionary"));
        return archive.write(dictionary);
    }

    private UID add(Object object) {
        objects.add(NSObject.fromJavaObject(object));
        int number = objects.size() - 1;
        return new UID("", new byte[]{(byte) number});
    }

    private NSArray addAll(Collection<?> all) {
        return new NSArray(all.stream().map(this::add).toArray(NSObject[]::new));
    }

    private UID addClass(String name) {
        NSDictionary type = new NSDictionary();
        type.put("$classname", name);
        type.put("$classes", NSObject.fromJavaObject(new String[]{name, "NSObject"}));
        return add(type);
    }

    private byte[] write(NSDictionary root) {
        NSDictionary top = new NSDictionary(), archive = new NSDictionary();
        top.put("root", add(root));
        archive.put("$version", VERSION);
        archive.put("$archiver", "NSKeyedArchiver");
        archive.put("$top", top);
        archive.put("$objects", new NSArray(objects.toArray(new NSObject[0])));
        try {
            return BinaryPropertyListWriter.writeToArray(archive);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

}
