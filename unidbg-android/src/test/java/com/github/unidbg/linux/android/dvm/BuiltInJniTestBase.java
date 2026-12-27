package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.linux.android.dvm.jni.ProxyDvmObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.util.Arrays;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/** Calls {@link AbstractJni} as native code does, with an app that is installed. */
public abstract class BuiltInJniTestBase {

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    protected BaseVM vm;
    protected AndroidApp app;

    @Before
    public void open() throws IOException {
        open(23, true);
    }

    protected final void open(int sdk, boolean is64Bit) throws IOException {
        open("signed.apk", sdk, is64Bit);
    }

    protected final void open(String apk, int sdk, boolean is64Bit) throws IOException {
        close();
        app = AndroidApp.builder(new File("src/test/resources/apk", apk)).setSdk(sdk).set64Bit(is64Bit).setRootDir(folder.newFolder())
                .addBackendFactory(TestBackends.of(is64Bit).get(0)).open();
        vm = (BaseVM) app.getVM();
    }

    @After
    public void close() throws IOException {
        if (app != null) {
            app.close();
        }
    }

    private static final class Arguments extends VarArg {
        Arguments(BaseVM vm, DvmMethod method, Object... values) {
            super(vm, method);
            for (Object value : values) {
                args.add(value == null ? 0 : value instanceof DvmObject ? vm.addLocalObject((DvmObject<?>) value) : value);
            }
        }
    }

    /**
     * @param values an object for native code, or a string or an array of bytes for one, or an Integer, a Long, a Float, a Double
     */
    protected final Object call(DvmObject<?> object, String signature, Object... values) {
        int index = signature.indexOf("->"), args = signature.indexOf('(');
        DvmClass dvmClass = vm.resolveClass(signature.substring(0, index));
        DvmMethod method = new DvmMethod(dvmClass, signature.substring(index + 2, args), signature.substring(args), object == null);
        Object[] arguments = Arrays.stream(values).map(value -> value instanceof String || value instanceof byte[] ? ProxyDvmObject.createObject(vm, value) : value).toArray();
        VarArg varArg = new Arguments(vm, method, arguments);
        Jni jni = vm.jni;
        if (method.isConstructor() && object == null) {
            return jni.newObject(vm, dvmClass, method, varArg);
        }
        boolean isStatic = object == null;
        switch (signature.charAt(signature.indexOf(')') + 1)) {
            case 'V':
                if (isStatic) {
                    jni.callStaticVoidMethod(vm, dvmClass, method, varArg);
                } else {
                    jni.callVoidMethod(vm, object, method, varArg);
                }
                return null;
            case 'Z':
                return isStatic ? jni.callStaticBooleanMethod(vm, dvmClass, method, varArg) : jni.callBooleanMethod(vm, object, method, varArg);
            case 'B':
                return isStatic ? jni.callStaticByteMethod(vm, dvmClass, method, varArg) : jni.callByteMethod(vm, object, method, varArg);
            case 'C':
                return isStatic ? jni.callStaticCharMethod(vm, dvmClass, method, varArg) : jni.callCharMethod(vm, object, method, varArg);
            case 'S':
                return isStatic ? jni.callStaticShortMethod(vm, dvmClass, method, varArg) : jni.callShortMethod(vm, object, method, varArg);
            case 'I':
                return isStatic ? jni.callStaticIntMethod(vm, dvmClass, method, varArg) : jni.callIntMethod(vm, object, method, varArg);
            case 'J':
                return isStatic ? jni.callStaticLongMethod(vm, dvmClass, method, varArg) : jni.callLongMethod(vm, object, method, varArg);
            case 'F':
                return isStatic ? jni.callStaticFloatMethod(vm, dvmClass, method, varArg) : jni.callFloatMethod(vm, object, method, varArg);
            case 'D':
                return isStatic ? jni.callStaticDoubleMethod(vm, dvmClass, method, varArg) : jni.callDoubleMethod(vm, object, method, varArg);
            default:
                return isStatic ? jni.callStaticObjectMethod(vm, dvmClass, method, varArg) : jni.callObjectMethod(vm, object, method, varArg);
        }
    }

    protected final DvmObject<?> callObject(DvmObject<?> object, String signature, Object... values) {
        return (DvmObject<?>) call(object, signature, values);
    }

    /** @return the value of an object, which has that class for native code */
    protected final Object value(String className, DvmObject<?> object) {
        assertEquals(className, object.getObjectType().getClassName());
        return object.getValue();
    }

    protected final Object string(DvmObject<?> object) {
        return value("java/lang/String", object);
    }

    protected final void assertThrown(String className, String message, Runnable call) {
        assertNull(vm.getThrowable());
        call.run();
        DvmObject<?> throwable = vm.getThrowable();
        assertEquals(className, throwable.getObjectType().getClassName());
        DvmObject<?> text = callObject(throwable, "java/lang/Throwable->getMessage()Ljava/lang/String;");
        assertEquals(message, text == null ? null : string(text));
        vm.throwException(null);
    }

    protected final void assertUnsupported(String message, Runnable call) {
        UnsupportedOperationException e = assertThrows(UnsupportedOperationException.class, call::run);
        assertTrue(e.getMessage(), e.getMessage().startsWith(message));
        assertNull(vm.getThrowable());
    }

    protected final DvmObject<?> field(String className, String name, String type) {
        return vm.jni.getStaticObjectField(vm, vm.resolveClass(className), new DvmField(vm.resolveClass(className), name, type, true));
    }

}
