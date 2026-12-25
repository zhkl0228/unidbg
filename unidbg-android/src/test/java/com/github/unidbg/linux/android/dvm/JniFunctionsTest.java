package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.arm.NestedRun;
import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.jni.ProxyClassFactory;
import com.github.unidbg.linux.android.dvm.jni.ProxyDvmObject;
import com.test.JniFunctions;
import org.junit.Test;

import java.io.File;
import java.lang.reflect.Array;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * Native code calls the functions of JNINativeInterface, those of a type once for each type and each way to pass arguments,
 * and checks what they do. It is in src/test/native/android/jni_functions.c.
 */
public class JniFunctionsTest {

    private static final List<String> TYPES = Arrays.asList("Boolean", "Byte", "Char", "Short", "Int", "Long", "Float", "Double");

    private interface Check {
        void run(AndroidEmulator emulator, DvmClass dvmClass, DvmObject<?> object, List<String> calls);
    }

    /** With a Jni that gets every call, and with the classes of the host. */
    private void run(Check check) throws Exception {
        for (boolean proxy : new boolean[]{false, true}) {
            for (BackendFactory factory : TestBackends.of(true)) {
                run(check, AndroidEmulatorBuilder.for64Bit(), factory, 23, "arm64-v8a", proxy);
                run(check, AndroidEmulatorBuilder.for64Bit(), factory, 36, "arm64-v8a", proxy);
            }
            for (BackendFactory factory : TestBackends.of(false)) {
                run(check, AndroidEmulatorBuilder.for32Bit(), factory, 23, "armeabi-v7a", proxy);
                run(check, AndroidEmulatorBuilder.for32Bit(), factory, 19, "armeabi-v7a", proxy);
            }
        }
    }

    private void run(Check check, AndroidEmulatorBuilder builder, BackendFactory factory, int sdk, String abi, boolean proxy) throws Exception {
        try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
            emulator.getMemory().setLibraryResolver(new AndroidResolver(sdk));
            VM vm = emulator.createDalvikVM();
            List<String> calls = new ArrayList<>();
            if (proxy) {
                JniFunctions.reset();
                vm.setDvmClassFactory(new ProxyClassFactory());
            } else {
                vm.setJni((Jni) Proxy.newProxyInstance(getClass().getClassLoader(), new Class<?>[]{Jni.class}, new Members(emulator, calls)));
            }
            vm.loadLibrary(new File("src/test/native/android/libs/" + abi + "/libjni_functions.so"), false);
            DvmClass dvmClass = vm.resolveClass("com/test/JniFunctions");
            DvmObject<?> object = proxy ? ProxyDvmObject.createObject(vm, new JniFunctions()) : dvmClass.newObject(null);
            check.run(emulator, dvmClass, object, calls);
        } catch (AssertionError e) {
            throw new AssertionError(factory.getClass().getSimpleName() + ", sdk " + sdk + ", " + abi + ", proxy=" + proxy, e);
        }
    }

    /** Knows the members by their name. */
    private static class Members implements InvocationHandler {
        private final AndroidEmulator emulator;
        private final List<String> calls;
        private final Map<String, Object> fields = new HashMap<>();
        Members(AndroidEmulator emulator, List<String> calls) {
            this.emulator = emulator;
            this.calls = calls;
        }
        @Override
        public Object invoke(Object proxy, Method callback, Object[] args) throws Exception {
            String name = callback.getName();
            if (name.startsWith("accept")) {
                return true;
            }
            if (name.startsWith("toReflected")) {
                return null;
            }
            BaseVM vm = (BaseVM) args[0];
            if ("allocObject".equals(name)) {
                return ((DvmClass) args[1]).newObject(null);
            }
            if (args[2] instanceof DvmField) {
                DvmField field = (DvmField) args[2];
                calls.add(name);
                if (args.length == 4) {
                    fields.put(field.getFieldName(), args[3]);
                    return null;
                }
                Class<?> type = callback.getReturnType();
                return fields.getOrDefault(field.getFieldName(), type.isPrimitive() ? Array.get(Array.newInstance(type, 1), 0) : null);
            }
            DvmMethod method = (DvmMethod) args[2];
            VarArg varArg = (VarArg) args[3];
            assertEquals(name, name.endsWith("V"), varArg instanceof VaList);
            calls.add(name);
            return call(vm, method, varArg, args[1]);
        }
        private Object call(BaseVM vm, DvmMethod method, VarArg varArg, Object object) throws Exception {
            switch (method.getMethodName()) {
                case "value":
                    return ((DvmObject<?>) object).getValue();
                case "getMethod":
                    return method.getDvmClass().newReflectedMethod("value", "()Ljava/lang/String;", false);
                case "getConstructor":
                    return method.getDvmClass().newReflectedMethod("<init>", "(IDLjava/lang/String;)V", false);
                case "getField":
                    return method.getDvmClass().newReflectedField("count", "I", true);
                case "getParseInt":
                    return vm.resolveClass("java/lang/reflect/Method").newObject(JniFunctions.getParseInt());
                case "getIntegerConstructor":
                    return vm.resolveClass("java/lang/reflect/Constructor").newObject(JniFunctions.getIntegerConstructor());
                case "getMaxValue":
                    return vm.resolveClass("java/lang/reflect/Field").newObject(JniFunctions.getMaxValue());
                case "fail":
                    vm.throwException(vm.resolveClass("com/test/JniFunctions$Failure").newObject(null));
                    return null;
                case "failStatic":
                    vm.throwException(vm.resolveClass("com/test/JniFunctions$Failure").newObject(null));
                    return 0;
                case "jump":
                case "jumpStatic":
                    throw NestedRun.runToFunction(method.getDvmClass().findNativeFunction(emulator, "jumped(I)I").peer);
                case "callVoid":
                case "callStaticVoid":
                    checkFew(varArg);
                    fields.merge("count", 1, (count, one) -> (int) count + (int) one);
                    return null;
                case "<init>":
                    checkFew(varArg);
                    return method.getDvmClass().newObject(varArg.getObjectArg(2));
                case "callObject":
                case "callStaticObject":
                    assertEquals(-1L, varArg.getLongArg(0));
                    assertEquals(1.5f, varArg.getFloatArg(1), 0);
                    return varArg.getObjectArg(2);
            }
            checkMany(varArg);
            for (Method host : JniFunctions.class.getMethods()) {
                if (host.getName().equals(method.getMethodName())) {
                    return host.invoke(new JniFunctions(), JniFunctions.ARGS);
                }
            }
            throw new AssertionError(method);
        }
        private static void checkFew(VarArg varArg) {
            assertEquals(5, varArg.getIntArg(0));
            assertEquals(-0.5, varArg.getDoubleArg(1), 0);
            assertEquals("string", varArg.getObjectArg(2).getValue());
        }
        private static void checkMany(VarArg varArg) {
            Object[] args = new Object[JniFunctions.ARGS.length];
            for (int i = 0; i < args.length; i++) {
                switch (varArg.method.decodeArgsShorty()[i].getType()) {
                    case 'J':
                        args[i] = varArg.getLongArg(i);
                        break;
                    case 'F':
                        args[i] = varArg.getFloatArg(i);
                        break;
                    case 'D':
                        args[i] = varArg.getDoubleArg(i);
                        break;
                    case 'Z':
                        args[i] = BaseVM.valueOf(varArg.getIntArg(i));
                        break;
                    case 'B':
                        args[i] = (byte) varArg.getIntArg(i);
                        break;
                    case 'C':
                        args[i] = (char) varArg.getIntArg(i);
                        break;
                    case 'S':
                        args[i] = (short) varArg.getIntArg(i);
                        break;
                    case 'L':
                        args[i] = varArg.getObjectArg(i).getValue();
                        break;
                    default:
                        args[i] = varArg.getIntArg(i);
                }
            }
            assertArrayEquals(JniFunctions.ARGS, args);
        }
    }

    @Test
    public void calls() throws Exception {
        run((emulator, dvmClass, object, calls) -> {
            assertEquals(0, dvmClass.callStaticJniMethodInt(emulator, "calls(Lcom/test/JniFunctions;Ljava/lang/String;)I", object, "string"));
            if (calls.isEmpty()) {
                return; // the host was called
            }
            List<String> expected = new ArrayList<>();
            for (String type : TYPES) {
                for (String kind : new String[]{"", "", "Static"}) {
                    String name = "call" + kind + type + "Method";
                    expected.addAll(Arrays.asList(name, name + "V", name + "V"));
                }
            }
            assertEquals(expected, calls);
        });
    }

    @Test
    public void fields() throws Exception {
        run((emulator, dvmClass, object, calls) -> {
            assertEquals(0, dvmClass.callStaticJniMethodInt(emulator, "fields(Lcom/test/JniFunctions;)I", object));
            if (calls.isEmpty()) {
                return; // the host has the fields
            }
            List<String> expected = new ArrayList<>();
            for (String type : TYPES) {
                for (String kind : new String[]{"", "Static"}) {
                    String getter = "get" + kind + type + "Field";
                    expected.addAll(Arrays.asList(getter, "set" + kind + type + "Field", getter));
                }
            }
            assertEquals(expected, calls);
        });
    }

    @Test
    public void objects() throws Exception {
        check("objects(Lcom/test/JniFunctions;Ljava/lang/String;)I", true, "string");
    }

    @Test
    public void voids() throws Exception {
        check("voids(Lcom/test/JniFunctions;Ljava/lang/String;)I", true, "string");
    }

    @Test
    public void arrays() throws Exception {
        check("arrays()I", false);
    }

    @Test
    public void strings() throws Exception {
        check("strings(Ljava/lang/String;)I", false, "a\u4e2db\u6587");
    }

    @Test
    public void reflection() throws Exception {
        check("reflection(Lcom/test/JniFunctions;)I", true);
    }

    @Test
    public void others() throws Exception {
        check("others(Lcom/test/JniFunctions;)I", true);
    }

    @Test
    public void missing() throws Exception {
        check("missing()I", false);
    }

    @Test
    public void throwing() throws Exception {
        check("throwing(Lcom/test/JniFunctions;)I", true);
    }

    /** The classes of what the maps return are not public, and the JDK closes them to reflection from Java 16 on. */
    @Test
    public void entries() throws Exception {
        Map<String, String> hashMap = new HashMap<>();
        hashMap.put("a", "a1");
        hashMap.put("bc", "bc2");
        for (Map<String, String> map : Arrays.asList(hashMap, new TreeMap<>(hashMap), Collections.unmodifiableMap(hashMap))) {
            run((emulator, dvmClass, object, calls) -> {
                if (dvmClass.getValue() != null) {
                    assertEquals("line", 0, dvmClass.callStaticJniMethodInt(emulator, "entries(Ljava/util/Map;)I", ProxyDvmObject.createObject(dvmClass.vm, map)));
                }
            });
        }
    }

    private void check(String method, boolean passObject, Object... args) throws Exception {
        run((emulator, dvmClass, object, calls) -> {
            dvmClass.vm.resolveClass("java/lang/IllegalStateException", dvmClass.vm.resolveClass("java/lang/Throwable"));
            List<Object> all = new ArrayList<>();
            if (passObject) {
                all.add(object);
            }
            all.addAll(Arrays.asList(args));
            assertEquals("line", 0, dvmClass.callStaticJniMethodInt(emulator, method, all.toArray()));
        });
    }

    /** Native code runs instead of a method of Java. */
    @Test
    public void nestedRun() throws Exception {
        run((emulator, dvmClass, object, calls) -> {
            if (dvmClass.getValue() == null) {
                assertEquals("line", 0, dvmClass.callStaticJniMethodInt(emulator, "jump(Lcom/test/JniFunctions;)I", object));
            }
        });
    }

    @Test
    public void fatalError() throws Exception {
        run((emulator, dvmClass, object, calls) -> {
            try {
                dvmClass.callStaticJniMethod(emulator, "fatal()V");
            } catch (RuntimeException e) {
                assertTrue(e.toString(), e.toString().contains("the end"));
            }
        });
    }

}
