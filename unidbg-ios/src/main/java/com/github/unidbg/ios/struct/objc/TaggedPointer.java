package com.github.unidbg.ios.struct.objc;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.pointer.UnidbgPointer;
import com.sun.jna.Pointer;

/**
 * An object without memory: its pointer has the value itself, and a number for its class. The runtime tells debuggers how to
 * read one.
 */
final class TaggedPointer {

    private static final String PREFIX = "_objc_debug_taggedpointer_";

    private TaggedPointer() {
    }

    static boolean isTagged(Emulator<?> emulator, Pointer pointer) {
        return emulator.is64Bit() && UnidbgPointer.nativeValue(pointer) < 0;
    }

    static UnidbgPointer getClass(Emulator<?> emulator, Pointer pointer) {
        Module module = emulator.getMemory().findModule("libobjc.A.dylib");
        long value = UnidbgPointer.nativeValue(pointer);
        long mask = getVariable(emulator, module, "ext_mask").getLong(0);
        long obfuscator = getVariable(emulator, module, "obfuscator").getLong(0); // random, and the tables of the classes are in the order that it makes
        String kind = ((value ^ obfuscator) & mask) == mask ? "ext_" : "";
        int shift = getVariable(emulator, module, kind + "slot_shift").getInt(0);
        long slot = value >>> shift & getVariable(emulator, module, kind + "slot_mask").getLong(0);
        return (UnidbgPointer) getVariable(emulator, module, kind + "classes").getPointer(slot * 8);
    }

    private static Pointer getVariable(Emulator<?> emulator, Module module, String name) {
        return module.findSymbolByName(PREFIX + name, false).createPointer(emulator);
    }

}
