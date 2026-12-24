package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.ReadHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.arm.backend.WriteHook;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Test;

import java.util.function.IntUnaryOperator;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

/** Java code that native code calls calls native code again, as on a device. */
public class JniNestedCallTest extends JniGuestCode {

    /** What the Java method that native code calls does. */
    private IntUnaryOperator javaMethod;
    private UnidbgPointer javaMethodId;

    private void createWithJavaMethod(boolean is64Bit) {
        create(is64Bit, 23);
        vm.setJni(new AbstractJni() {
            @Override
            public int callStaticIntMethod(BaseVM vm, DvmClass dvmClass, DvmMethod dvmMethod, VarArg varArg) {
                return javaMethod.applyAsInt(varArg.getIntArg(0));
            }
        });
        UnidbgPointer env = (UnidbgPointer) vm.getJNIEnv();
        UnidbgPointer function = env.getPointer(0).getPointer((long) GET_STATIC_METHOD_ID * emulator.getPointerSize());
        long id = Module.emulateFunction(emulator, function.peer, env, dvmClass.hashCode(), string("java"), string("(I)I")).longValue();
        javaMethodId = UnidbgPointer.pointer(emulator, is64Bit ? id : id & 0xffffffffL);
    }

    /** sum(n) = n + (n &lt;&lt; 16) + java(n), with n in a callee-saved register and on the stack during the call. */
    private void registerSum() {
        Code code = new Code();
        code.line(code.is64Bit ? "stp x19, x2, [sp, #-16]!" : "push {r2, r4}");
        code.line(code.is64Bit ? "mov x19, x2" : "mov r4, r2");
        code.line(code.is64Bit ? "mov x3, x2" : "mov r3, r2");
        code.jni(CALL_STATIC_INT_METHOD, dvmClass.hashCode(), javaMethodId);
        code.line(code.is64Bit ? "add x0, x0, x19" : "add r0, r0, r4");
        code.line(code.is64Bit ? "ldp x19, x1, [sp], #16" : "pop {r1, r4}");
        code.line(code.is64Bit ? "add x0, x0, x1, lsl #16" : "add r0, r0, r1, lsl #16");
        registerNative("sum", "(I)I", code);
    }

    private int sum(int n) {
        return dvmClass.callStaticJniMethodInt(emulator, "sum(I)I", n);
    }

    private void checkRecursion(boolean is64Bit) {
        createWithJavaMethod(is64Bit);
        registerSum();
        javaMethod = n -> n == 0 ? 0 : sum(n - 1);
        for (int i = 0; i < 3; i++) {
            assertEquals(55 + (55 << 16), sum(10));
        }
        assertFalse(emulator.isRunning());

        javaMethod = n -> {
            if (n == 0) {
                throw new IllegalStateException("from Java");
            }
            return sum(n - 1);
        };
        assertEquals("the innermost call fails, with -1", -1 + 3 + (3 << 16), sum(2));
        javaMethod = n -> n == 0 ? 0 : sum(n - 1);
        assertEquals("after a failure", 3 + (3 << 16), sum(2));
    }

    /** A native method that lets the other thread run twice, with a reference in between. */
    private Slot[] registerLeaf(int globalArray) {
        Code leaf = new Code();
        Slot ref = leaf.jni(GET_OBJECT_ARRAY_ELEMENT, globalArray, 1);
        leaf.yield();
        leaf.yield();
        Slot type = leaf.jni(GET_OBJECT_REF_TYPE, ref);
        registerNative("leaf", "()V", leaf);
        return new Slot[]{ref, type};
    }

    /** @param worker whether the thread of native code calls Java, else the main thread. */
    private void checkThreads(boolean is64Bit, boolean worker) {
        createWithJavaMethod(is64Bit);
        int globalArray = vm.addGlobalObject(new ArrayObject(objects(2)));
        Slot[] leaf = registerLeaf(globalArray);

        Code caller = new Code();
        if (worker) {
            caller.invoke(ATTACH_CURRENT_THREAD, new Slot().pointer, 0);
        }
        Slot ref = caller.jni(GET_OBJECT_ARRAY_ELEMENT, globalArray, 0);
        Slot result = caller.jni(CALL_STATIC_INT_METHOD, dvmClass.hashCode(), javaMethodId, 7);
        Slot type = caller.jni(GET_OBJECT_REF_TYPE, ref);
        Slot leafType = caller.jni(GET_OBJECT_REF_TYPE, leaf[0]);

        StringBuilder order = new StringBuilder();
        Code other = new Code();
        other.yield(); // to the caller, whose Java code calls the leaf
        other.java(() -> order.append("other "));

        javaMethod = n -> {
            order.append("call ");
            dvmClass.callStaticJniMethod(emulator, "leaf()V");
            order.append("return ");
            return n * 3;
        };
        registerNative("run", "(I)V", worker ? other : caller);
        emulator.getThreadDispatcher().addThread(new GuestThread((worker ? caller : other).end()));
        dvmClass.callStaticJniMethod(emulator, "run(I)V", 0);
        assertEquals("the other thread ends during the call", "call other return ", order.toString());
        assertEquals(21, result.get());
        assertEquals("a reference of the caller", VM.JNILocalRefType, type.get());
        assertEquals("a reference of the leaf", VM.JNILocalRefType, leaf[1].get());
        assertEquals("a reference of the leaf, after it", VM.JNIInvalidRefType, leafType.get());
    }

    /** Hooks call a function that changes the registers and the flags another one uses. */
    private void checkHooks(boolean is64Bit) {
        createWithJavaMethod(is64Bit);
        Code clobber = new Code();
        for (int i = 0; i < 4; i++) {
            clobber.set(i, 0x77);
        }
        clobber.line(is64Bit ? "cmp x0, #0" : "cmp r0, #0");
        UnidbgPointer clobberCode = clobber.end();

        Code code = new Code();
        Slot memory = new Slot();
        Slot written = new Slot();
        code.set(3, 0x11);
        code.set(1, written.pointer);
        code.set(2, memory.pointer);
        code.line(is64Bit ? "cmp x3, #0x11" : "cmp r3, #0x11");
        code.line(is64Bit ? "ldr w0, [x2]" : "ldr r0, [r2]");
        code.line(is64Bit ? "str w3, [x1]" : "str r3, [r1]");
        code.line(is64Bit ? "add w0, w0, w3" : "add r0, r0, r3");
        code.line(is64Bit ? "csinc w0, w0, wzr, eq" : "movne r0, #1");
        UnidbgPointer function = code.end();
        memory.pointer.setInt(0, 0x2200);

        int[] hits = new int[3];
        IntUnaryOperator call = index -> {
            hits[index]++;
            return Module.emulateFunction(emulator, clobberCode.peer, 0, 0, 0).intValue();
        };
        Backend backend = emulator.getBackend();
        backend.hook_add_new(new ReadHook() {
            @Override
            public void hook(Backend backend, long address, int size, Object user) {
                assertEquals(0x77, call.applyAsInt(0));
            }
            @Override
            public void onAttach(UnHook unHook) {
            }
            @Override
            public void detach() {
            }
        }, memory.pointer.peer, memory.pointer.peer, null);
        backend.hook_add_new(new WriteHook() {
            @Override
            public void hook(Backend backend, long address, int size, long value, Object user) {
                assertEquals(0x77, call.applyAsInt(1));
            }
            @Override
            public void onAttach(UnHook unHook) {
            }
            @Override
            public void detach() {
            }
        }, written.pointer.peer, written.pointer.peer, null);
        for (int offset = 0; offset < 0x100; offset += 4) { // at the instructions between the cmp and the use of its flags
            if (function.getInt(offset) == (is64Bit ? 0xb9400040 : 0xe5920000)) {
                emulator.attach().addBreakPoint(function.peer + offset + 8, (emulator, address) -> {
                    assertEquals(0x77, call.applyAsInt(2));
                    return true;
                });
            }
        }
        for (int i = 1; i <= 3; i++) {
            assertEquals(0x2211, Module.emulateFunction(emulator, function.peer, 0, 0, 0).intValue());
            assertEquals(0x11, written.get());
            for (int hit : hits) {
                assertEquals(i, hit);
            }
        }
    }

    @Test
    public void recursion32() {
        checkRecursion(false);
    }

    @Test
    public void recursion64() {
        checkRecursion(true);
    }

    @Test
    public void worker32() {
        checkThreads(false, true);
    }

    @Test
    public void worker64() {
        checkThreads(true, true);
    }

    @Test
    public void mainThread32() {
        checkThreads(false, false);
    }

    @Test
    public void mainThread64() {
        checkThreads(true, false);
    }

    @Test
    public void hooks32() {
        checkHooks(false);
    }

    @Test
    public void hooks64() {
        checkHooks(true);
    }

}
