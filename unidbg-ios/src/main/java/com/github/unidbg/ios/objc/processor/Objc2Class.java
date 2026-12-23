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
        return new Objc2Class(image.readCString(image.readRebase(ro + 24)), Objc2Method.loadMethods(image, image.readRebase(ro + 32)));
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
