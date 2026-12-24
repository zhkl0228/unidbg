package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.spi.AbstractLoader;
import org.junit.Test;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

/** The functions that give native code a copy of a string or an array, also where the memory lies above 4 GB. */
public class JniStringTest {

    // The indexes of the functions in JNINativeInterface.
    private static final int GET_STRING_CHARS = 165;
    private static final int GET_STRING_UTF_CHARS = 169;
    private static final int RELEASE_STRING_UTF_CHARS = 170;
    private static final int GET_BYTE_ARRAY_ELEMENTS = 184;
    private static final int RELEASE_BYTE_ARRAY_ELEMENTS = 192;

    private static final String TEXT = "123\u4e2d\u6587";

    private AndroidEmulator emulator;
    private VM vm;

    @Test
    public void strings32() throws Exception {
        check(AndroidEmulatorBuilder.for32Bit(), 0x20000000L);
    }

    @Test
    public void strings64() throws Exception {
        check(AndroidEmulatorBuilder.for64Bit(), 0x20000000L);
    }

    @Test
    public void highAddresses() throws Exception {
        check(AndroidEmulatorBuilder.for64Bit(), 0x6c7d000000L);
    }

    private void check(AndroidEmulatorBuilder builder, long base) throws Exception {
        try (AndroidEmulator emulator = builder.addBackendFactory(new Unicorn2Factory(false)).build()) {
            Method method = AbstractLoader.class.getDeclaredMethod("setMMapBaseAddress", long.class);
            method.setAccessible(true);
            method.invoke(emulator.getMemory(), base);
            this.emulator = emulator;
            vm = emulator.createDalvikVM();

            assertArrayEquals((TEXT + "\0").getBytes(StandardCharsets.UTF_8), getCopy(GET_STRING_UTF_CHARS, new StringObject(vm, TEXT), base, 10));
            assertArrayEquals((TEXT + "\0").getBytes(StandardCharsets.UTF_16LE), getCopy(GET_STRING_CHARS, new StringObject(vm, TEXT), base, 12));
            assertArrayEquals(new byte[]{1, 2, 3}, getCopy(GET_BYTE_ARRAY_ELEMENTS, new ByteArray(vm, new byte[]{1, 2, 3}), base, 3));
        }
    }

    /** Every call gives memory of its own, which stays until it is released, whatever becomes of the other. */
    @Test
    public void copiesOfTheirOwn() throws Exception {
        for (AndroidEmulatorBuilder builder : new AndroidEmulatorBuilder[]{AndroidEmulatorBuilder.for32Bit(), AndroidEmulatorBuilder.for64Bit()}) {
            try (AndroidEmulator emulator = builder.addBackendFactory(new Unicorn2Factory(false)).build()) {
                this.emulator = emulator;
                vm = emulator.createDalvikVM();

                ByteArray array = new ByteArray(vm, new byte[]{1, 2, 3});
                int ref = vm.addLocalObject(array);
                UnidbgPointer first = call(GET_BYTE_ARRAY_ELEMENTS, ref, null);
                first.setByte(0, (byte) 9);
                UnidbgPointer second = call(GET_BYTE_ARRAY_ELEMENTS, ref, null);
                assertNotEquals(first, second);
                assertArrayEquals(new byte[]{1, 2, 3}, second.getByteArray(0, 3));
                call(RELEASE_BYTE_ARRAY_ELEMENTS, ref, second, VM.JNI_ABORT);
                assertArrayEquals(new byte[]{9, 2, 3}, first.getByteArray(0, 3));
                call(RELEASE_BYTE_ARRAY_ELEMENTS, ref, first, 0);
                assertArrayEquals(new byte[]{9, 2, 3}, array.getValue());
                assertFalse(((DvmObject<?>) array).hasMemoryBlock());

                StringObject string = new StringObject(vm, TEXT);
                ref = vm.addLocalObject(string);
                UnidbgPointer utf = call(GET_STRING_UTF_CHARS, ref, null);
                UnidbgPointer chars = call(GET_STRING_CHARS, ref, null);
                assertEquals(TEXT, utf.getString(0));
                call(RELEASE_STRING_UTF_CHARS, ref, utf);
                assertArrayEquals(TEXT.getBytes(StandardCharsets.UTF_16LE), chars.getByteArray(0, TEXT.length() * 2));
                call(GET_STRING_UTF_CHARS, ref, null);
                assertTrue(string.hasMemoryBlock());
                string.onDeleteRef();
                assertFalse("what is left is freed with the last reference", string.hasMemoryBlock());
            }
        }
    }

    private UnidbgPointer call(int function, Object... args) {
        List<Object> list = new ArrayList<>();
        list.add(vm.getJNIEnv());
        list.addAll(Arrays.asList(args));
        UnidbgPointer table = (UnidbgPointer) vm.getJNIEnv().getPointer(0);
        return UnidbgPointer.pointer(emulator, Module.emulateFunction(emulator, table.getPointer((long) function * emulator.getPointerSize()).peer, list.toArray()));
    }

    private byte[] getCopy(int function, DvmObject<?> object, long base, int size) {
        UnidbgPointer isCopy = emulator.getMemory().malloc(4, true).getPointer();
        isCopy.setInt(0, -1);
        UnidbgPointer table = (UnidbgPointer) vm.getJNIEnv().getPointer(0);
        Number address = Module.emulateFunction(emulator, table.getPointer((long) function * emulator.getPointerSize()).peer,
                vm.getJNIEnv(), vm.addLocalObject(object), isCopy);
        assertEquals(0xffffff01, isCopy.getInt(0)); // a jboolean is one byte
        UnidbgPointer copy = UnidbgPointer.pointer(emulator, address);
        assertEquals(base, copy.peer & -0x1000000L);
        return copy.getByteArray(0, size);
    }

}
