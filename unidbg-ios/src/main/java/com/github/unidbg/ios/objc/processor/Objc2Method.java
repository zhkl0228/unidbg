package com.github.unidbg.ios.objc.processor;

import com.github.unidbg.ios.FileImage;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

final class Objc2Method {

    /** The methods of the method_list_t at the address: entsizeAndFlags, count, then the methods. */
    static List<Objc2Method> loadMethods(FileImage image, long list) {
        if (list == 0) {
            return Collections.emptyList();
        }
        int entsizeAndFlags = image.readInt(list);
        int count = image.readInt(list + 4);
        List<Objc2Method> methods = new ArrayList<>(count);
        switch (entsizeAndFlags) {
            case 24: // method_t: the selector name, the types and the imp
            case 24 | 3: // the same, which the builder of a dyld shared cache has made unique and sorted
                for (int i = 0; i < count; i++) {
                    long method = list + 8 + 24L * i;
                    methods.add(new Objc2Method(image.readCString(image.readRebase(method)), image.readRebase(method + 16)));
                }
                break;
            case 0x8000000c: // smallMethodListFlag, method_t::small: the offsets of the selector reference, the types and the imp
                for (int i = 0; i < count; i++) {
                    long method = list + 8 + 12L * i;
                    long selectorReference = method + image.readInt(method);
                    methods.add(new Objc2Method(image.readCString(image.readRebase(selectorReference)), method + 8 + image.readInt(method + 8)));
                }
                break;
            case 0xc000000f: // relativeMethodSelectorsAreDirectFlag: the same in a dyld shared cache, unique and sorted, with the selector itself
            case 0xe000000f: // since iOS 27 the types are where such an offset tells as well
                for (int i = 0; i < count; i++) {
                    long method = list + 8 + 12L * i;
                    methods.add(new Objc2Method(image.readMethodName(method), method + 8 + image.readInt(method + 8)));
                }
                break;
            case 3: // the empty list, which the builder of a dyld shared cache gives to classes without methods
                break;
            default:
                throw new IllegalStateException("Unknown method list entsizeAndFlags=0x" + Integer.toHexString(entsizeAndFlags) + " at 0x" + Long.toHexString(list));
        }
        return methods;
    }

    final String name;
    /** The address of the implementation, in the file. */
    final long imp;

    private Objc2Method(String name, long imp) {
        this.name = name;
        this.imp = imp;
    }

    @Override
    public String toString() {
        return name + "@0x" + Long.toHexString(imp);
    }
}
