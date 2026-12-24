package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.api.DirectByteBuffer;
import com.github.unidbg.linux.android.dvm.array.ByteArray;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.virtualmodule.android.AndroidModule;
import com.github.unidbg.virtualmodule.android.JniGraphics;
import org.junit.After;
import org.junit.Test;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/** The direct buffers of the JNI: each function called alone, and by a library that has them from Java and makes its own. */
public class DirectByteBufferTest {

    // The indexes of the functions in JNINativeInterface.
    private static final int NEW_DIRECT_BYTE_BUFFER = 229;
    private static final int GET_DIRECT_BUFFER_ADDRESS = 230;
    private static final int GET_DIRECT_BUFFER_CAPACITY = 231;

    private AndroidEmulator emulator;
    private BaseVM vm;

    private void create(boolean is64Bit) throws Exception {
        tearDown();
        AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
        emulator = builder.addBackendFactory(new Unicorn2Factory(false)).build();
        emulator.getMemory().setLibraryResolver(new AndroidResolver(23));
        vm = (BaseVM) emulator.createDalvikVM();
        vm.setJni(new AbstractJni() {
        });
    }

    @After
    public void tearDown() throws Exception {
        if (emulator != null) {
            emulator.close();
        }
    }

    @Test
    public void functions64() throws Exception {
        create(true);
        functions();
    }

    @Test
    public void functions32() throws Exception {
        create(false);
        functions();
    }

    private void functions() {
        UnidbgPointer memory = emulator.getMemory().malloc(16, true).getPointer();
        int ref = call(NEW_DIRECT_BYTE_BUFFER, memory, 16L).intValue();
        DirectByteBuffer buffer = vm.getObject(ref);
        assertEquals("java/nio/DirectByteBuffer", buffer.getObjectType().getClassName());
        assertTrue(buffer.isInstanceOf(vm.resolveClass("java/nio/Buffer")));
        assertEquals(16, buffer.capacity());
        memory.setInt(12, 0x12345678);
        assertEquals(0x12345678, buffer.getValue().getInt(12));

        assertEquals(memory.peer, address(ref));
        assertEquals(16, call(GET_DIRECT_BUFFER_CAPACITY, ref).longValue());

        int array = vm.addLocalObject(new ByteArray(vm, new byte[16]));
        for (int other : new int[]{0, array}) {
            assertEquals(0, address(other));
            assertEquals(-1, call(GET_DIRECT_BUFFER_CAPACITY, other).longValue());
        }
    }

    private long address(int ref) {
        return UnidbgPointer.nativeValue(UnidbgPointer.pointer(emulator, call(GET_DIRECT_BUFFER_ADDRESS, ref)));
    }

    private Number call(int function, Object... args) {
        Object[] arguments = new Object[args.length + 1];
        arguments[0] = vm.getJNIEnv();
        System.arraycopy(args, 0, arguments, 1, args.length);
        UnidbgPointer table = (UnidbgPointer) vm.getJNIEnv().getPointer(0);
        return Module.emulateFunction(emulator, table.getPointer((long) function * emulator.getPointerSize()).peer, arguments);
    }

    @Test
    public void library64() throws Exception {
        create(true);
        library("arm64-v8a");
    }

    @Test
    public void library32() throws Exception {
        create(false);
        library("armeabi-v7a");
    }

    private void library(String abi) throws Exception {
        new JniGraphics(emulator, vm).register(emulator.getMemory());
        new AndroidModule(emulator, vm).register(emulator.getMemory());
        DalvikModule module = vm.loadLibrary(new File("src/test/resources/example_binaries/" + abi + "/libtmessages.29.so"), true);
        module.callJNI_OnLoad(emulator);
        encrypt();
        resample();
        fromLibrary(module.getModule());
    }

    private void encrypt() throws Exception {
        byte[] key = new byte[32];
        byte[] iv = new byte[16];
        byte[] plain = new byte[64];
        for (int i = 0; i < plain.length; i++) {
            plain[i] = (byte) (i * 7);
        }
        Arrays.fill(key, (byte) 3);
        Arrays.fill(iv, (byte) 5);
        DirectByteBuffer buffer = DirectByteBuffer.allocate(vm, plain.length);
        buffer.getValue().write(plain);
        vm.resolveClass("org/telegram/messenger/Utilities").callStaticJniMethod(emulator,
                "aesCbcEncryption(Ljava/nio/ByteBuffer;[B[BIII)V", buffer, key, iv.clone(), 0, plain.length, 1);
        Cipher cipher = Cipher.getInstance("AES/CBC/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        assertArrayEquals(cipher.doFinal(plain), buffer.getValue().getByteArray(0, plain.length));
    }

    /** The library takes the numbers of samples from the capacities, and writes no more than the second buffer holds. */
    private void resample() {
        assertEquals(160, resample(147, 256));
        assertEquals(100, resample(441, 100));
    }

    private int resample(int from, int to) {
        DirectByteBuffer input = DirectByteBuffer.allocate(vm, from * 2);
        for (int i = 0; i < from; i++) {
            input.getValue().setShort(i * 2L, (short) 1000);
        }
        DirectByteBuffer output = DirectByteBuffer.allocate(vm, to * 2);
        int count = vm.resolveClass("org/telegram/messenger/voip/Resampler").callStaticJniMethodInt(emulator,
                "convert44to48(Ljava/nio/ByteBuffer;Ljava/nio/ByteBuffer;)I", input, output);
        assertEquals(1000, output.getValue().getShort(0));
        return count;
    }

    private void fromLibrary(Module module) {
        DvmClass manager = vm.resolveClass("org/telegram/tgnet/ConnectionsManager");
        DvmClass nativeByteBuffer = vm.resolveClass("org/telegram/tgnet/NativeByteBuffer");

        // The library wraps memory of its own.
        manager.callStaticJniMethod(emulator, "native_setJava(Z)V", false);
        UnidbgPointer memory = emulator.getMemory().malloc(24, true).getPointer();
        UnidbgPointer object = emulator.getMemory().malloc(256, true).getPointer();
        module.callFunction(emulator, "_ZN16NativeByteBufferC1EPhj", object, memory, 24);
        DirectByteBuffer wrapped = nativeByteBuffer.callStaticJniMethodObject(emulator, "native_getJavaByteBuffer(J)Ljava/nio/ByteBuffer;", object.peer);
        assertEquals(memory.peer, wrapped.getValue().peer);
        assertEquals(24, wrapped.capacity());

        // The library has Java allocate.
        manager.callStaticJniMethod(emulator, "native_setJava(Z)V", true);
        long address = nativeByteBuffer.callStaticJniMethodLong(emulator, "native_getFreeBuffer(I)J", 1024);
        DirectByteBuffer allocated = nativeByteBuffer.callStaticJniMethodObject(emulator, "native_getJavaByteBuffer(J)Ljava/nio/ByteBuffer;", address);
        assertEquals(1024 + 200, allocated.capacity()); // the size of its pool that 1024 bytes fit in
    }

}
