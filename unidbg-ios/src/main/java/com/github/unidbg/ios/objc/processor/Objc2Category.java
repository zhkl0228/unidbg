package com.github.unidbg.ios.objc.processor;

import com.github.unidbg.ios.FileImage;

import java.util.List;

final class Objc2Category {

    private static final String CLASS_SYMBOL_PREFIX = "_OBJC_CLASS_$_";

    /** The category_t at the address: name, cls, instanceMethods, classMethods, then protocols and properties. */
    static Objc2Category read(FileImage image, long address) {
        String className;
        String bound = image.readBind(address + 8); // The class of another image
        if (bound == null) {
            className = Objc2Class.read(image, image.readRebase(address + 8)).name;
        } else if (bound.startsWith(CLASS_SYMBOL_PREFIX)) {
            className = bound.substring(CLASS_SYMBOL_PREFIX.length());
        } else {
            throw new IllegalStateException("The class of the category at 0x" + Long.toHexString(address) + " is bound to " + bound);
        }
        // Named as the compiler names its methods: Class(Category)
        String name = className + '(' + image.readCString(image.readRebase(address)) + ')';
        return new Objc2Category(name, Objc2Method.loadMethods(image, image.readRebase(address + 16)), Objc2Method.loadMethods(image, image.readRebase(address + 24)));
    }

    final String name;
    final List<Objc2Method> instanceMethods;
    final List<Objc2Method> classMethods;

    private Objc2Category(String name, List<Objc2Method> instanceMethods, List<Objc2Method> classMethods) {
        this.name = name;
        this.instanceMethods = instanceMethods;
        this.classMethods = classMethods;
    }

    @Override
    public String toString() {
        return name;
    }

}
