package com.github.unidbg.ios.objc;

import com.github.unidbg.CallResult;
import com.github.unidbg.Emulator;
import com.github.unidbg.GuestCall;
import com.github.unidbg.Module;
import com.github.unidbg.PointerArg;
import com.github.unidbg.Symbol;
import com.github.unidbg.ios.struct.objc.ObjcClass;
import com.github.unidbg.ios.struct.objc.ObjcObject;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.pointer.UnidbgPointer;

/**
 * The call of a method with the types that it is declared with.
 */
final class MethodCall {

    private static final int TYPE_LENGTH = 256;
    private static final String QUALIFIERS = "rnNoORV"; // such as const, in front of a type

    private final Emulator<?> emulator;
    private final ObjC objc;
    private final Module library;
    private final ObjcObject object;
    private final String name;
    private final UnidbgPointer selector;
    private final char returnType;
    private final char[] types; // without those of self and _cmd

    /**
     * @throws IllegalArgumentException when the class does not declare the method
     */
    MethodCall(Emulator<?> emulator, ObjC objc, ObjcObject object, String selector) {
        this.emulator = emulator;
        this.objc = objc;
        this.library = emulator.getMemory().findModule("libobjc.A.dylib");
        this.object = object;
        ObjcClass objcClass = object.getObjClass();
        this.name = (objcClass.isMetaClass() ? "+[" : "-[") + objcClass.getName() + " " + selector + "]";
        this.selector = (UnidbgPointer) objc.registerName(selector);

        UnidbgPointer method = callRuntime("class_getInstanceMethod", objcClass, this.selector).getPointer();
        if (method == null) {
            throw new IllegalArgumentException("There is no " + name);
        }
        this.returnType = getType(method, "method_getReturnType");
        this.types = new char[callRuntime("method_getNumberOfArguments", method).intValue() - 2];
        for (int i = 0; i < types.length; i++) {
            types[i] = getType(method, "method_getArgumentType", i + 2);
        }
    }

    private CallResult callRuntime(String function, Object... args) {
        Symbol symbol = library.findSymbolByName("_" + function, false);
        return GuestCall.call(emulator, function, symbol.getAddress(), args);
    }

    /**
     * @param index of an argument, none for the type of the result
     */
    private char getType(UnidbgPointer method, String function, Object... index) {
        Memory memory = emulator.getMemory();
        long sp = memory.getStackPoint();
        try {
            UnidbgPointer buffer = memory.allocateStack(TYPE_LENGTH);
            if (index.length == 0) {
                callRuntime(function, method, buffer, TYPE_LENGTH);
            } else {
                callRuntime(function, method, index[0], buffer, TYPE_LENGTH);
            }
            String type = buffer.getString(0);
            int i = 0;
            while (QUALIFIERS.indexOf(type.charAt(i)) != -1) {
                i++;
            }
            char c = type.charAt(i);
            if ("{([".indexOf(c) != -1) {
                throw new UnsupportedOperationException(name + " takes or returns a structure, which only its own code can call: " + type);
            }
            return c;
        } finally {
            memory.setStackPoint(sp);
        }
    }

    Object call(Object... args) {
        if (args.length != types.length) {
            throw new IllegalArgumentException(name + " has " + types.length + " arguments, and " + args.length + " are given");
        }
        return emulator.callGuest(() -> {
            UnidbgPointer pool = callRuntime("objc_autoreleasePoolPush").getPointer();
            Object[] arguments = new Object[args.length + 2];
            arguments[0] = object;
            arguments[1] = selector;
            for (int i = 0; i < args.length; i++) {
                arguments[i + 2] = toType(types[i], args[i]);
            }
            Object result = toJava(GuestCall.call(emulator, name, library.findSymbolByName("_objc_msgSend", false).getAddress(), arguments));
            if (result instanceof ObjcObject) {
                callRuntime("objc_retain", result);
            }
            callRuntime("objc_autoreleasePoolPop", pool);
            if (result instanceof ObjcObject) {
                callRuntime("objc_autorelease", result); // lives as long as what call gives
            }
            return result;
        });
    }

    private Object toType(char type, Object arg) {
        switch (type) {
            case '@':
                if (arg instanceof String) {
                    return objc.newString((String) arg);
                }
                if (arg instanceof byte[]) {
                    return objc.newData((byte[]) arg);
                }
                return checkPointer(arg);
            case ':':
                return arg instanceof String ? objc.registerName((String) arg) : checkPointer(arg);
            case '#':
                return checkPointer(arg);
            case 'f':
                return ((Number) arg).floatValue();
            case 'd':
                return ((Number) arg).doubleValue();
            default:
                return arg;
        }
    }

    private Object checkPointer(Object arg) {
        if (arg == null || arg instanceof PointerArg || arg instanceof CallResult) {
            return arg;
        }
        throw new IllegalArgumentException(name + " takes an object, not the " + arg.getClass().getName() + " " + arg);
    }

    private Object toJava(CallResult result) {
        int value = result.intValue();
        switch (returnType) {
            case 'v':
                return null;
            case 'B':
                return (value & 0xff) != 0;
            case 'c':
                return (int) (byte) value;
            case 'C':
                return value & 0xff;
            case 's':
                return (int) (short) value;
            case 'S':
                return value & 0xffff;
            case 'i':
            case 'l':
                return value;
            case 'I':
            case 'L':
                return value & 0xffffffffL;
            case 'q':
            case 'Q':
                return result.longValue();
            case 'f':
                return result.floatValue();
            case 'd':
                return result.doubleValue();
            case '*':
                return result.getString();
            case '@':
                return toJava(ObjcObject.create(emulator, result.getPointer()));
            case '#':
                return ObjcClass.create(emulator, result.getPointer());
            case '^':
            case ':':
                return result.getPointer();
            default:
                throw new UnsupportedOperationException(name + " returns the type " + returnType);
        }
    }

    private Object toJava(ObjcObject object) {
        if (isKindOf(object, "NSString")) {
            return object.toNSString().getString();
        }
        return isKindOf(object, "NSData") ? object.toNSData().getBytes() : object;
    }

    /**
     * Foundation has the class, which a target can do without.
     */
    private boolean isKindOf(ObjcObject object, String className) {
        ObjcClass objcClass = objc.lookUpClass(className);
        return object != null && objcClass != null && object.callObjcInt("isKindOfClass:", objcClass) == 1;
    }

}
