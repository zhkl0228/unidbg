package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.CallResult;
import com.github.unidbg.linux.android.dvm.array.PrimitiveArray;
import com.github.unidbg.linux.android.dvm.jni.ProxyDvmObject;

/**
 * The call of a native method with the types of its signature.
 */
final class JniCall {

    private final BaseVM vm;
    private final String method;
    private final Shorty[] types;
    private final char returnType;

    /**
     * @param method with its signature
     */
    JniCall(BaseVM vm, String method) {
        int begin = method.indexOf('('), end = method.indexOf(')');
        if (begin == -1 || end == -1) {
            throw new IllegalArgumentException("The signature is missing, as in " + method + "(Ljava/lang/String;)[B");
        }
        this.vm = vm;
        this.method = method;
        this.types = Shorty.parse(method.substring(begin + 1, end));
        this.returnType = method.charAt(end + 1);
    }

    /**
     * @param object the class for a static method
     * @throws JniException for what is thrown and not caught
     */
    Object call(DvmClass dvmClass, DvmObject<?> object, Object... args) {
        if (args.length != types.length) {
            throw new IllegalArgumentException(method + " has " + types.length + " arguments, and " + args.length + " are given");
        }
        Object[] arguments = new Object[args.length];
        for (int i = 0; i < args.length; i++) {
            arguments[i] = toType(types[i].getType(), args[i]);
        }
        return vm.localRefs.call(() -> {
            CallResult result = CallResult.of(vm.getEmulator(), dvmClass.getName() + "->" + method, DvmObject.callJniMethod(vm.getEmulator(), vm, dvmClass, object, method, arguments));
            DvmObject<?> throwable = vm.getThrowable();
            if (throwable != null) {
                throw new JniException(dvmClass.getName() + "->" + method, vm.getObjectType(throwable).getName(), throwable);
            }
            return toJava(result);
        });
    }

    /**
     * The width of a number decides where it goes, so an int for a long becomes one.
     */
    private Object toType(char type, Object arg) {
        switch (type) {
            case 'L': // an array as well
                return ProxyDvmObject.createObject(vm, arg);
            case 'J':
                return ((Number) arg).longValue();
            case 'F':
                return ((Number) arg).floatValue();
            case 'D':
                return ((Number) arg).doubleValue();
            case 'C':
                return (int) (Character) arg;
            default:
                return arg;
        }
    }

    private Object toJava(CallResult result) {
        int value = result.intValue();
        switch (returnType) {
            case 'V':
                return null;
            case 'Z':
                return BaseVM.valueOf(value & 0xff);
            case 'B':
                return (byte) value;
            case 'C':
                return (char) value;
            case 'S':
                return (short) value;
            case 'I':
                return value;
            case 'J':
                return result.longValue();
            case 'F':
                return result.floatValue();
            case 'D':
                return result.doubleValue();
            case 'L':
            case '[':
                DvmObject<?> object = vm.getObject(value);
                return object instanceof StringObject || object instanceof PrimitiveArray ? object.getValue() : object;
            default:
                throw new IllegalArgumentException("Unknown type of the result: " + method);
        }
    }

}
