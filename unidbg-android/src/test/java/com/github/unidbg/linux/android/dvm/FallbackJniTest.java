package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import org.junit.Test;

import java.lang.reflect.Array;
import java.lang.reflect.Method;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;

/** A callback that is not overridden logs a warning and returns the default of its type, it does not throw. */
public class FallbackJniTest {

    @Test
    public void unimplementedMethodsReturnTypedDefaults() {
        FallbackJni jni = new FallbackJni() {};

        assertEquals(0, jni.callStaticIntMethodV(null, null, "test/x->a()I", null));
        assertEquals(0L, jni.callStaticLongMethodV(null, null, "test/x->b()J", null));
        assertEquals(false, jni.callStaticBooleanMethodV(null, null, "test/x->c()Z", null));
        assertEquals(0, jni.callIntMethodV(null, null, "test/x->d()I", null));
        assertNull(jni.callObjectMethodV(null, null, "test/x->e()V", null));
        assertNull(jni.callStaticObjectMethodV(null, null, "test/x->f()V", null));
        assertEquals(0, jni.getIntField(null, null, "test/x->g()I"));
        jni.callStaticVoidMethodV(null, null, "test/x->h()V", null);
        jni.setIntField(null, null, "test/x->i()V", 42);
    }

    /** All that a Jni has, for a signature that nobody knows. */
    @Test
    public void everyCallback() throws Exception {
        try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().build()) {
            BaseVM vm = (BaseVM) emulator.createDalvikVM();
            DvmClass dvmClass = vm.resolveClass("test/x");
            for (Method method : Jni.class.getMethods()) {
                Class<?>[] types = method.getParameterTypes();
                if (types.length < 3 || types[2] != String.class || method.getName().startsWith("accept")) {
                    continue;
                }
                Object[] args = new Object[types.length];
                args[0] = vm;
                args[1] = dvmClass;
                args[2] = "test/x->unknown";
                if (types.length == 4 && types[3].isPrimitive()) {
                    args[3] = getDefault(types[3]);
                }
                Object ret = method.invoke(new FallbackJni(), args);
                if (method.getName().startsWith("newObject") || "allocObject".equals(method.getName())) {
                    assertSame(method.toString(), dvmClass, ((DvmObject<?>) ret).getObjectType());
                } else {
                    assertEquals(method.toString(), getDefault(method.getReturnType()), ret);
                }
            }
        }
    }

    private static Object getDefault(Class<?> type) {
        return type.isPrimitive() && type != void.class ? Array.get(Array.newInstance(type, 1), 0) : null;
    }

    @Test
    public void subclassOverrideWins() {
        FallbackJni jni = new FallbackJni() {
            @Override
            public int callStaticIntMethodV(BaseVM vm, DvmClass dvmClass, String signature, VaList vaList) {
                return 77;
            }
        };
        assertEquals(77, jni.callStaticIntMethodV(null, null, "test/x->a()I", null));
    }
}
