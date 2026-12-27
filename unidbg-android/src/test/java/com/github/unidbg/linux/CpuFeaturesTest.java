package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.android.AndroidARM64Emulator;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.UnixSyscallHandler;
import org.junit.Test;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.File;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Collections;
import java.util.Random;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

/**
 * What programs are told of the CPU, and that it has it. In src/test/native/android/cpu_features.c.
 */
public class CpuFeaturesTest extends NativeLibraryTest {

    public CpuFeaturesTest() {
        super("cpu_features");
    }

    @Test
    public void procAuxv() throws IOException {
        check(0, "proc_auxv");
    }

    @Test
    public void processAuxv() throws IOException {
        check(0, "process_auxv");
    }

    @Test
    public void instructions() throws IOException {
        check(0, "instructions");
    }

    @Test
    public void idRegisters() throws IOException {
        check64(0, "id_registers");
    }

    @Test
    public void waitForEvent() throws IOException {
        check(0, "wait_for_event");
    }

    @Test
    public void values() throws IOException {
        check(0, "hwcap2");
        for (BackendFactory factory : TestBackends.of(false)) {
            try (AndroidEmulator emulator = AndroidEmulatorBuilder.for32Bit().addBackendFactory(factory).build()) {
                assertEquals(0x3fb0d6, load(emulator, 23).callFunction(emulator, "hwcap").intValue());
            }
        }
    }

    private static Module load(AndroidEmulator emulator, int sdk) {
        Memory memory = emulator.getMemory();
        memory.setLibraryResolver(new AndroidResolver(sdk));
        return memory.load(new File("src/test/native/android/libs/" + (emulator.is64Bit() ? "arm64-v8a" : "armeabi-v7a") + "/libcpu_features.so"));
    }

    @Test
    public void ofAnotherDevice() throws IOException {
        for (BackendFactory factory : TestBackends.of(true)) {
            try (AndroidEmulator emulator = new AndroidARM64Emulator("test", null, Collections.singleton(factory)) {
                @Override
                protected UnixSyscallHandler<AndroidFileIO> createSyscallHandler(SvcMemory svcMemory) {
                    return new ARM64SyscallHandler(svcMemory) {
                        @Override
                        protected long getHwcap(Backend backend) {
                            return 0x10119fff;
                        }
                        @Override
                        protected long getHwcap2() {
                            return 1;
                        }
                    };
                }
            }) {
                Module module = load(emulator, 23);
                assertEquals(0x10119fff, module.callFunction(emulator, "hwcap").intValue());
                assertEquals(1, module.callFunction(emulator, "hwcap2").intValue());
                assertEquals(0, module.callFunction(emulator, "proc_auxv").intValue());
            }
        }
    }

    /** libcrypto.so picks its code by the features */
    @Test
    public void crypto() throws IOException, GeneralSecurityException {
        for (BackendFactory factory : TestBackends.of(true)) {
            checkCrypto(AndroidEmulatorBuilder.for64Bit(), factory, 23);
        }
        for (BackendFactory factory : TestBackends.of(false)) {
            checkCrypto(AndroidEmulatorBuilder.for32Bit(), factory, 23);
            checkCrypto(AndroidEmulatorBuilder.for32Bit(), factory, 19);
        }
    }

    private static byte[] random(int size) {
        byte[] bytes = new byte[size];
        new Random(size).nextBytes(bytes);
        return bytes;
    }

    private static void checkCrypto(AndroidEmulatorBuilder builder, BackendFactory factory, int sdk) throws IOException, GeneralSecurityException {
        try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
            Memory memory = emulator.getMemory();
            memory.setLibraryResolver(new AndroidResolver(sdk));
            Module crypto = memory.load(new File("src/main/resources/android/sdk" + sdk + "/lib" + (emulator.is64Bit() ? "64" : "") + "/libcrypto.so"));
            byte[] data = random(1000);
            byte[] key = random(16);
            byte[] iv = random(12);
            UnidbgPointer input = memory.malloc(data.length, false).getPointer();
            input.write(data);
            UnidbgPointer output = memory.malloc(data.length + 32, false).getPointer();
            String name = factory.getClass().getSimpleName() + ", sdk " + sdk + ", " + emulator.is64Bit() + " ";
            for (String digest : new String[]{"SHA1", "SHA256", "SHA512"}) {
                crypto.callFunction(emulator, digest, input, data.length, output);
                byte[] expected = MessageDigest.getInstance(digest.replace("SHA", "SHA-")).digest(data);
                assertArrayEquals(name + digest, expected, output.getByteArray(0, expected.length));
            }
            SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, new IvParameterSpec(Arrays.copyOf(iv, 16)));
            assertArrayEquals(name + "CBC", cipher.doFinal(data), encrypt(emulator, crypto, "EVP_aes_128_cbc", key, Arrays.copyOf(iv, 16), input, data.length, output, 0));
            cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, new GCMParameterSpec(128, iv));
            assertArrayEquals(name + "GCM", cipher.doFinal(data), encrypt(emulator, crypto, "EVP_aes_128_gcm", key, iv, input, data.length, output, 16));
        }
    }

    private static final int EVP_CTRL_GCM_GET_TAG = 0x10;

    private static byte[] encrypt(AndroidEmulator emulator, Module crypto, String cipher, byte[] key, byte[] iv, UnidbgPointer input, int length, UnidbgPointer output, int tagLength) {
        Memory memory = emulator.getMemory();
        UnidbgPointer context = UnidbgPointer.pointer(emulator, crypto.callFunction(emulator, "EVP_CIPHER_CTX_new"));
        UnidbgPointer type = UnidbgPointer.pointer(emulator, crypto.callFunction(emulator, cipher));
        UnidbgPointer written = memory.malloc(4, false).getPointer();
        assertEquals(1, crypto.callFunction(emulator, "EVP_EncryptInit_ex", context, type, null, key, iv).intValue());
        assertEquals(1, crypto.callFunction(emulator, "EVP_EncryptUpdate", context, output, written, input, length).intValue());
        int size = written.getInt(0);
        assertEquals(1, crypto.callFunction(emulator, "EVP_EncryptFinal_ex", context, output.share(size), written).intValue());
        size += written.getInt(0);
        if (tagLength > 0) {
            assertEquals(1, crypto.callFunction(emulator, "EVP_CIPHER_CTX_ctrl", context, EVP_CTRL_GCM_GET_TAG, tagLength, output.share(size)).intValue());
        }
        return output.getByteArray(0, size + tagLength);
    }
}
