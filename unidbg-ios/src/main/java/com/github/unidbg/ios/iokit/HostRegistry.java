package com.github.unidbg.ios.iokit;

import com.dd.plist.NSDictionary;
import com.github.unidbg.ios.mach.Mach;
import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.LongByReference;
import com.sun.jna.ptr.PointerByReference;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Reads the registry of the Mac that this runs on, as it is at the moment.
 */
public final class HostRegistry {

    private interface CoreFoundation extends Library {
        CoreFoundation INSTANCE = Native.load("CoreFoundation", CoreFoundation.class);

        Pointer CFStringCreateWithCString(Pointer allocator, String string, int encoding);

        boolean CFStringGetCString(Pointer string, byte[] buffer, long size, int encoding);

        long CFDataGetLength(Pointer data);

        Pointer CFDataGetBytePtr(Pointer data);

        void CFRelease(Pointer object);
    }

    private interface IOKit extends Library {
        IOKit INSTANCE = Native.load("IOKit", IOKit.class);

        int IORegistryGetRootEntry(int mainPort);

        int IORegistryEntryGetChildIterator(int entry, String plane, IntByReference iterator);

        int IOIteratorNext(int iterator);

        int IOObjectRelease(int object);

        int IOObjectGetClass(int object, byte[] name);

        Pointer IOObjectCopySuperclassForClass(Pointer name);

        int IORegistryEntryGetRegistryEntryID(int entry, LongByReference id);

        int IORegistryEntryGetNameInPlane(int entry, String plane, byte[] name);

        int IORegistryEntryGetLocationInPlane(int entry, String plane, byte[] location);

        int IORegistryEntryCreateCFProperties(int entry, PointerByReference properties, Pointer allocator, int options);

        Pointer IOCFSerialize(Pointer object, long options);
    }

    private static final int NAME_SIZE = 128; // of io_name_t
    private static final int kCFStringEncodingUTF8 = 0x08000100;
    private static final int kIOCFSerializeToBinary = 1;

    private final Map<Long, RegistryEntry> entries = new HashMap<>();
    private final Map<String, String> superclasses = new HashMap<>();

    private HostRegistry() {
    }

    public static Registry read() {
        HostRegistry registry = new HostRegistry();
        RegistryEntry root = null;
        for (Plane plane : Plane.values()) {
            int object = IOKit.INSTANCE.IORegistryGetRootEntry(0);
            root = registry.addEntry(plane, object, null);
            check(IOKit.INSTANCE.IOObjectRelease(object));
        }
        return new Registry(root, registry.superclasses);
    }

    private RegistryEntry addEntry(Plane plane, int object, RegistryEntry parent) {
        LongByReference id = new LongByReference();
        check(IOKit.INSTANCE.IORegistryEntryGetRegistryEntryID(object, id));
        RegistryEntry entry = entries.get(id.getValue());
        if (entry == null) {
            entry = new RegistryEntry(id.getValue(), getClasses(object), readProperties(object));
            entries.put(id.getValue(), entry);
        }
        if (parent != null) {
            parent.addChild(plane, entry);
        }
        if (entry.isIn(plane)) { // it has another parent too
            return entry;
        }
        byte[] name = new byte[NAME_SIZE], location = new byte[NAME_SIZE];
        check(IOKit.INSTANCE.IORegistryEntryGetNameInPlane(object, plane.getName(), name));
        boolean located = IOKit.INSTANCE.IORegistryEntryGetLocationInPlane(object, plane.getName(), location) == Mach.KERN_SUCCESS;
        entry.setPosition(plane, Native.toString(name), located ? Native.toString(location) : null, parent);

        IntByReference iterator = new IntByReference();
        check(IOKit.INSTANCE.IORegistryEntryGetChildIterator(object, plane.getName(), iterator));
        int child;
        while ((child = IOKit.INSTANCE.IOIteratorNext(iterator.getValue())) != 0) {
            addEntry(plane, child, entry);
            check(IOKit.INSTANCE.IOObjectRelease(child));
        }
        check(IOKit.INSTANCE.IOObjectRelease(iterator.getValue()));
        return entry;
    }

    private List<String> getClasses(int object) {
        byte[] name = new byte[NAME_SIZE];
        check(IOKit.INSTANCE.IOObjectGetClass(object, name));
        List<String> classes = new ArrayList<>();
        for (String className = Native.toString(name); className != null; className = superclasses.computeIfAbsent(className, HostRegistry::getSuperclass)) {
            classes.add(className);
        }
        return classes;
    }

    /**
     * @return null for one that comes from no other
     */
    private static String getSuperclass(String className) {
        Pointer name = CoreFoundation.INSTANCE.CFStringCreateWithCString(null, className, kCFStringEncodingUTF8);
        Pointer superclass = IOKit.INSTANCE.IOObjectCopySuperclassForClass(name);
        CoreFoundation.INSTANCE.CFRelease(name);
        if (superclass == null) {
            return null;
        }
        byte[] text = new byte[NAME_SIZE];
        CoreFoundation.INSTANCE.CFStringGetCString(superclass, text, text.length, kCFStringEncodingUTF8);
        CoreFoundation.INSTANCE.CFRelease(superclass);
        return Native.toString(text);
    }

    private static NSDictionary readProperties(int object) {
        PointerByReference properties = new PointerByReference();
        check(IOKit.INSTANCE.IORegistryEntryCreateCFProperties(object, properties, null, 0));
        Pointer data = IOKit.INSTANCE.IOCFSerialize(properties.getValue(), kIOCFSerializeToBinary);
        byte[] content = CoreFoundation.INSTANCE.CFDataGetBytePtr(data).getByteArray(0, (int) CoreFoundation.INSTANCE.CFDataGetLength(data));
        CoreFoundation.INSTANCE.CFRelease(data);
        CoreFoundation.INSTANCE.CFRelease(properties.getValue());
        return (NSDictionary) BinaryProperties.read(content);
    }

    private static void check(int result) {
        if (result != Mach.KERN_SUCCESS) {
            throw new IllegalStateException("IOKit fails with 0x" + Integer.toHexString(result));
        }
    }

}
