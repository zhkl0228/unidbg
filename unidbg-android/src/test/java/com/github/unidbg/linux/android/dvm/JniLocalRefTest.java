package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.linux.android.dvm.array.ArrayObject;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.fail;

/** As on a device, a local reference is there until its native method returns, and for its own thread. */
public class JniLocalRefTest extends JniGuestCode {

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
                assertEquals("find method failed: none()V, com/test/Refs has registered [run([Ljava/lang/Object;)V], and no module exports Java_com_test_Refs_none", e.getMessage());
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
        assertEquals("an argument", sdk >= 23 ? VM.JNILocalRefType : VM.JNIInvalidRefType, argumentDeleted.get());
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
    public void framesAndroid16() {
        checkFrames(true, 36);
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
    public void threadsAndroid16() {
        checkThreads(true, 36);
    }

    @Test
    public void threadsDalvik() {
        checkThreads(false, 19);
    }

}
