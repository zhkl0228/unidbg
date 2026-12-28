package com.github.unidbg.ios.objc.processor;

import com.github.unidbg.ios.FileImage;

import java.util.List;

final class Objc2Class {

    /** The low bits of the data of a class mark Swift classes. */
    private static final long FAST_DATA_MASK = 0x7ffffffffff8L;

    /** The class_t at the address: isa, superclass, cache, vtable, then the data, which points to its class_ro_t. */
    static Objc2Class read(FileImage image, long address) {
        long ro = image.readRebase(address + 32) & FAST_DATA_MASK;
        // class_ro_t: flags, instanceStart, instanceSize, reserved, ivarLayout, then the name and the base methods
        return new Objc2Class(image.readCString(image.readRebase(ro + 24)), Objc2Method.loadMethods(image, getOwnList(image, image.readRebase(ro + 32))));
    }

    /**
     * The builder of a dyld shared cache puts the categories of a class with it since iOS 17: a relative_list_list_t, whose address
     * is odd, leads to the methods of each, and at last to those of the class, which is an empty list if it has none.
     */
    private static long getOwnList(FileImage image, long list) {
        if ((list & 1) == 0) {
            return list;
        }
        long last = (list & ~1) + 8L * image.readInt((list & ~1) + 4); // the size of an entry, how many there are, then the entries
        return last + (image.readLong(last) >> 16); // the index of the image, 16 bits, then the offset of the list
    }

    /** The metaclass of the class_t at the address: its isa. */
    static Objc2Class readMetaclass(FileImage image, long address) {
        return read(image, image.readRebase(address));
    }

    final String name;
    final List<Objc2Method> methods;

    private Objc2Class(String name, List<Objc2Method> methods) {
        this.name = name;
        this.methods = methods;
    }

    @Override
    public String toString() {
        return name;
    }
}
