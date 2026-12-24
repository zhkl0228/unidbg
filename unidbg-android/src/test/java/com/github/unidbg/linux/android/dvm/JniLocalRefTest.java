package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.AbstractEmulator;
import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.Arm64Svc;
import com.github.unidbg.arm.ArmSvc;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.thread.ThreadTask;
import keystone.Keystone;
import keystone.KeystoneArchitecture;
import keystone.KeystoneMode;
import org.junit.After;
import org.junit.Test;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.fail;

/** As on a device, a local reference is there until its native method returns, and for its own thread. */
public class JniLocalRefTest {

    // The indexes of the functions in JNINativeInterface.
    private static final int THROW = 13;
    private static final int EXCEPTION_CLEAR = 17;
    private static final int PUSH_LOCAL_FRAME = 19;
    private static final int POP_LOCAL_FRAME = 20;
    private static final int DELETE_LOCAL_REF = 23;
    private static final int GET_OBJECT_ARRAY_ELEMENT = 173;
    private static final int GET_BYTE_ARRAY_ELEMENTS = 184;
    private static final int REGISTER_NATIVES = 215;
    private static final int EXCEPTION_CHECK = 228;
    private static final int GET_OBJECT_REF_TYPE = 232;

    // The indexes of the functions in JNIInvokeInterface.
    private static final int ATTACH_CURRENT_THREAD = 4;
    private static final int DETACH_CURRENT_THREAD = 5;

    private AndroidEmulator emulator;
    private VM vm;
    private DvmClass dvmClass;
    private UnidbgPointer data;
    private int used;

    private void create(boolean is64Bit, int sdk) {
        AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
        emulator = builder.addBackendFactory(new Unicorn2Factory(true)).build();
        emulator.getMemory().setLibraryResolver(new AndroidResolver(sdk));
        emulator.getSyscallHandler().setEnableThreadDispatcher(true);
        vm = emulator.createDalvikVM();
        dvmClass = vm.resolveClass("com/test/Refs");
        data = emulator.getMemory().mmap(0x4000, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
        used = 0;
    }

    @After
    public void tearDown() throws Exception {
        emulator.close();
    }

    /** Memory for a result of the guest's code, which it can pass on. */
    private class Slot {
        final UnidbgPointer pointer = UnidbgPointer.pointer(emulator, data.peer + 8L * used++);
        int get() {
            return pointer.getInt(0);
        }
    }

    /** Guest code that calls functions with constants and with what is in slots. */
    private class Code {
        final boolean is64Bit = emulator.is64Bit();
        final Slot argument = new Slot();
        final StringBuilder asm = new StringBuilder();
        Code() { // keep the first argument after the JNIEnv and the jclass
            line(is64Bit ? "stp x29, x30, [sp, #-16]!" : "push {r4, r7, r8, lr}");
            set(9, argument);
            line(is64Bit ? "str x2, [x9]" : "str r2, [r8]");
        }
        void line(String line) {
            asm.append(line).append('\n');
        }
        /** In 32-bit code, r8 stands in for x9 and ip for x16. */
        String register(int index) {
            return is64Bit ? "x" + index : index == 9 ? "r8" : index == 16 ? "ip" : "r" + index;
        }
        void set(int index, Object value) {
            String register = register(index);
            boolean slot = value instanceof Slot;
            long constant = slot ? ((Slot) value).pointer.peer : value instanceof UnidbgPointer ? ((UnidbgPointer) value).peer : ((Integer) value) & 0xffffffffL;
            line((is64Bit ? "movz " : "movw ") + register + ", #" + (constant & 0xffff));
            line((is64Bit ? "movk " : "movt ") + register + ", #" + (constant >> 16 & 0xffff) + (is64Bit ? ", lsl #16" : ""));
            if (constant >> 32 != 0) {
                line("movk " + register + ", #" + (constant >> 32 & 0xffff) + ", lsl #32");
            }
            if (slot && index != 9) {
                line("ldr " + register + ", [" + register + "]");
            }
        }
        Slot call(UnidbgPointer function, Object... args) {
            for (int i = 0; i < args.length; i++) {
                set(i, args[i]);
            }
            set(16, function);
            line(is64Bit ? "blr x16" : "blx ip");
            Slot result = new Slot();
            set(9, result);
            line(is64Bit ? "str x0, [x9]" : "str r0, [r8]");
            return result;
        }
        Slot jni(int index, Object... args) {
            return table(vm.getJNIEnv(), index, args);
        }
        void invoke(int index, Object... args) {
            table(vm.getJavaVM(), index, args);
        }
        private Slot table(com.sun.jna.Pointer env, int index, Object... args) {
            Object[] all = new Object[args.length + 1];
            all[0] = env;
            System.arraycopy(args, 0, all, 1, args.length);
            return call((UnidbgPointer) env.getPointer(0).getPointer((long) index * emulator.getPointerSize()), all);
        }
        void java(Runnable runnable) {
            SvcMemory svcMemory = emulator.getSvcMemory();
            call(svcMemory.registerSvc(is64Bit ? new Arm64Svc() {
                @Override
                public long handle(Emulator<?> emulator) {
                    runnable.run();
                    return 0;
                }
            } : new ArmSvc() {
                @Override
                public long handle(Emulator<?> emulator) {
                    runnable.run();
                    return 0;
                }
            }));
        }
        /** Let the other thread run, with sched_yield. */
        void yield() {
            line(is64Bit ? "mov x8, #124" : "mov r7, #158");
            line("svc #0");
        }
        UnidbgPointer end() {
            line(is64Bit ? "ldp x29, x30, [sp], #16" : "pop {r4, r7, r8, pc}");
            if (is64Bit) {
                line("ret");
            }
            UnidbgPointer pointer = emulator.getMemory().mmap(0x4000, UnicornConst.UC_PROT_ALL);
            try (Keystone keystone = new Keystone(is64Bit ? KeystoneArchitecture.Arm64 : KeystoneArchitecture.Arm, is64Bit ? KeystoneMode.LittleEndian : KeystoneMode.Arm)) {
                pointer.write(keystone.assemble(asm.toString()).getMachineCode());
            }
            return pointer;
        }
    }

    private class GuestThread extends ThreadTask {
        final UnidbgPointer code;
        GuestThread(UnidbgPointer code) {
            super(0x1234, emulator.getReturnAddress());
            this.code = code;
        }
        @Override
        protected Number runThread(AbstractEmulator<?> emulator) {
            Backend backend = emulator.getBackend();
            backend.reg_write(emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_SP : ArmConst.UC_ARM_REG_SP, allocateStack(emulator).peer);
            backend.reg_write(emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_LR : ArmConst.UC_ARM_REG_LR, until);
            return emulator.emulate(code.peer, until);
        }
        @Override
        public String toThreadString() {
            return "GuestThread";
        }
    }

    private UnidbgPointer string(String string) {
        UnidbgPointer pointer = emulator.getMemory().mmap(0x1000, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
        pointer.setString(0, string);
        return pointer;
    }

    private void callByAddress(UnidbgPointer function, int argument) {
        Module.emulateFunction(emulator, function.peer, vm.getJNIEnv(), dvmClass.hashCode(), argument);
    }

    private void registerNative(String name, String signature, Code code) {
        int pointerSize = emulator.getPointerSize();
        UnidbgPointer method = emulator.getMemory().mmap(0x1000, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
        method.setPointer(0, string(name));
        method.setPointer(pointerSize, string(signature));
        method.setPointer(pointerSize * 2L, code.end());
        UnidbgPointer env = (UnidbgPointer) vm.getJNIEnv();
        Module.emulateFunction(emulator, env.getPointer(0).getPointer((long) REGISTER_NATIVES * pointerSize).peer, env, dvmClass.hashCode(), method, 1);
    }

    private DvmObject<?>[] objects(int count) {
        DvmObject<?>[] objects = new DvmObject[count];
        for (int i = 0; i < count; i++) {
            objects[i] = dvmClass.newObject(i);
        }
        return objects;
    }

    private void checkFrames(boolean is64Bit, int sdk) {
        create(is64Bit, sdk);
        DvmObject<?>[] objects = objects(5);
        byte[] bytes = {1, 2, 3, 4};
        objects[4] = new ByteArray(vm, bytes);

        Code code = new Code();
        Slot array = code.argument;
        Slot first = code.jni(GET_OBJECT_ARRAY_ELEMENT, array, 0);
        Slot again = code.jni(GET_OBJECT_ARRAY_ELEMENT, array, 0);
        code.jni(DELETE_LOCAL_REF, first);
        Slot oneDeleted = code.jni(GET_OBJECT_REF_TYPE, again);
        code.jni(DELETE_LOCAL_REF, again);
        Slot bothDeleted = code.jni(GET_OBJECT_REF_TYPE, again);

        Slot outer = code.jni(GET_OBJECT_ARRAY_ELEMENT, array, 1);
        code.jni(PUSH_LOCAL_FRAME, 16);
        Slot inner = code.jni(GET_OBJECT_ARRAY_ELEMENT, array, 2);
        Slot survivor = code.jni(GET_OBJECT_ARRAY_ELEMENT, array, 3);
        Slot popped = code.jni(POP_LOCAL_FRAME, survivor);
        Slot outerType = code.jni(GET_OBJECT_REF_TYPE, outer);
        Slot innerType = code.jni(GET_OBJECT_REF_TYPE, inner);
        Slot poppedType = code.jni(GET_OBJECT_REF_TYPE, popped);

        Slot byteArray = code.jni(GET_OBJECT_ARRAY_ELEMENT, array, 4);
        Slot elements = code.jni(GET_BYTE_ARRAY_ELEMENTS, byteArray, 0);
        code.jni(DELETE_LOCAL_REF, byteArray);
        byte[][] read = new byte[1][];
        code.java(() -> read[0] = elements.pointer.getPointer(0).getByteArray(0, bytes.length));

        code.java(() -> {
            try {
                dvmClass.callStaticJniMethod(emulator, "none()V");
                fail();
            } catch (IllegalArgumentException e) {
                assertEquals("find method failed: none()V", e.getMessage());
            }
        });
        Slot afterFailedCall = code.jni(GET_OBJECT_REF_TYPE, outer);
        code.jni(DELETE_LOCAL_REF, array);
        Slot argumentDeleted = code.jni(GET_OBJECT_REF_TYPE, array);
        registerNative("run", "([Ljava/lang/Object;)V", code);

        ArrayObject arrayObject = new ArrayObject(objects);
        int added = vm.addLocalObject(objects[0]);
        dvmClass.callStaticJniMethod(emulator, "run([Ljava/lang/Object;)V", arrayObject);
        assertEquals("one of two deleted", VM.JNILocalRefType, oneDeleted.get());
        assertEquals("both deleted, not what Java added", VM.JNILocalRefType, bothDeleted.get());
        assertEquals("before the frame", VM.JNILocalRefType, outerType.get());
        assertEquals("of the frame", VM.JNIInvalidRefType, innerType.get());
        assertEquals("the result of the frame", VM.JNILocalRefType, poppedType.get());
        assertArrayEquals("not released", bytes, read[0]);
        assertEquals("a native method was not found", VM.JNILocalRefType, afterFailedCall.get());
        assertEquals("an argument", sdk == 23 ? VM.JNILocalRefType : VM.JNIInvalidRefType, argumentDeleted.get());
        for (int ref : new int[]{outer.get(), popped.get(), array.get(), added}) {
            assertNull("the method returned", vm.getObject(ref));
        }

        dvmClass.callStaticJniMethod(emulator, "run([Ljava/lang/Object;)V", arrayObject);
        assertEquals("both deleted", VM.JNIInvalidRefType, bothDeleted.get());
    }

    private void checkByAddress(boolean is64Bit) {
        create(is64Bit, 23);
        DvmObject<?>[] objects = objects(2);
        ArrayObject arrayObject = new ArrayObject(objects);

        Code code = new Code();
        Slot array = code.argument;
        Slot first = code.jni(GET_OBJECT_ARRAY_ELEMENT, array, 0);
        code.jni(DELETE_LOCAL_REF, first);
        Slot deleted = code.jni(GET_OBJECT_REF_TYPE, first);
        Slot second = code.jni(GET_OBJECT_ARRAY_ELEMENT, array, 1);
        code.jni(DELETE_LOCAL_REF, array);
        Slot argumentDeleted = code.jni(GET_OBJECT_REF_TYPE, array);
        UnidbgPointer function = code.end();

        int added = vm.addLocalObject(arrayObject);
        for (int i = 0; i < 2; i++) { // with the same reference
            callByAddress(function, added);
            assertEquals("a reference of the function", VM.JNIInvalidRefType, deleted.get());
            assertEquals("a reference Java added", VM.JNILocalRefType, argumentDeleted.get());
            assertSame(arrayObject, vm.getObject(added));
            assertSame("a result, after the call", objects[1], vm.getObject(second.get()));
        }
        int addedLater = vm.addLocalObject(new ArrayObject(objects));
        callByAddress(function, addedLater);
        assertEquals("a reference Java added after a call", VM.JNILocalRefType, argumentDeleted.get());
    }

    private void checkThreads(boolean is64Bit, int sdk) {
        create(is64Bit, sdk);
        DvmObject<?>[] objects = objects(2);
        byte[] bytes = {5, 6, 7, 8};
        ByteArray byteArray = new ByteArray(vm, bytes);
        ArrayObject arrayObject = new ArrayObject(objects);
        int globalArray = vm.addGlobalObject(arrayObject);
        int globalBytes = vm.addGlobalObject(byteArray);
        int globalThrowable = vm.addGlobalObject(vm.resolveClass("java/lang/RuntimeException").newObject("of the thread"));

        Code worker = new Code();
        Slot env = new Slot();
        worker.invoke(ATTACH_CURRENT_THREAD, env.pointer, 0);
        Slot ref = worker.jni(GET_OBJECT_ARRAY_ELEMENT, globalArray, 0);
        Slot elements = worker.jni(GET_BYTE_ARRAY_ELEMENTS, globalBytes, 0);
        worker.jni(THROW, globalThrowable);
        worker.yield(); // the first call of the main thread returns here
        Slot type = worker.jni(GET_OBJECT_REF_TYPE, ref);
        Slot exception = worker.jni(EXCEPTION_CHECK);
        byte[][] read = new byte[1][];
        worker.java(() -> read[0] = elements.pointer.getPointer(0).getByteArray(0, bytes.length));
        worker.jni(EXCEPTION_CLEAR);
        worker.invoke(DETACH_CURRENT_THREAD);
        Slot detached = worker.jni(GET_OBJECT_REF_TYPE, ref);
        worker.yield();

        Code main = new Code();
        Slot mainRef = main.jni(GET_OBJECT_ARRAY_ELEMENT, globalArray, 1);
        main.yield();
        Slot mainException = main.jni(EXCEPTION_CHECK);
        Slot mainType = main.jni(GET_OBJECT_REF_TYPE, mainRef);
        registerNative("run", "([B)V", main);

        emulator.getThreadDispatcher().addThread(new GuestThread(worker.end()));
        dvmClass.callStaticJniMethod(emulator, "run([B)V", byteArray);
        assertEquals("the exception of the thread", 0, mainException.get());
        assertEquals(VM.JNILocalRefType, mainType.get());
        assertNull(vm.getObject(mainRef.get()));
        assertSame("of the thread that still runs", objects[0], vm.getObject(ref.get()));

        dvmClass.callStaticJniMethod(emulator, "run([B)V", byteArray);
        assertEquals("the thread's reference", VM.JNILocalRefType, type.get());
        assertEquals("the thread's exception", 1, exception.get());
        assertArrayEquals("elements of a global array", bytes, read[0]);
        assertEquals("the main thread's references, when another detaches", VM.JNILocalRefType, mainType.get());
        assertEquals("detached", VM.JNIInvalidRefType, detached.get());
    }

    @Test
    public void frames32() {
        checkFrames(false, 23);
    }

    @Test
    public void frames64() {
        checkFrames(true, 23);
    }

    @Test
    public void framesDalvik() {
        checkFrames(false, 19);
    }

    @Test
    public void byAddress32() {
        checkByAddress(false);
    }

    @Test
    public void byAddress64() {
        checkByAddress(true);
    }

    @Test
    public void threads32() {
        checkThreads(false, 23);
    }

    @Test
    public void threads64() {
        checkThreads(true, 23);
    }

    @Test
    public void threadsDalvik() {
        checkThreads(false, 19);
    }

}
