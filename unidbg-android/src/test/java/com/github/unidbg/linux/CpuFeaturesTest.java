package com.github.unidbg.linux;

import com.github.unidbg.CallResult;
import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.pointer.UnidbgPointer;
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
            try (AndroidApp app = builder("cpu_features", "armeabi-v7a", factory).open()) {
                app.load();
                assertEquals(0x3fb0d6, app.call("hwcap").intValue());
            }
        }
    }

    @Test
    public void ofAnotherDevice() {
        for (BackendFactory factory : TestBackends.of(true)) {
            try (AndroidApp app = builder("cpu_features", "arm64-v8a", factory).setSyscallHandler(OtherDevice::new).open()) {
                app.load();
                assertEquals(0x10119fff, app.call("hwcap").intValue());
                assertEquals(1, app.call("hwcap2").intValue());
                assertEquals(0, app.call("proc_auxv").intValue());
            }
        }
    }

    private static class OtherDevice extends ARM64SyscallHandler {
        OtherDevice(SvcMemory svcMemory) {
            super(svcMemory);
        }
        @Override
        protected long getHwcap(Backend backend) {
            return 0x10119fff;
        }
        @Override
        protected long getHwcap2() {
            return 1;
        }
    }

    /** libcrypto.so picks its code by the features */
    @Test
    public void crypto() throws GeneralSecurityException {
        for (BackendFactory factory : TestBackends.of(true)) {
            checkCrypto(factory, 23, true);
        }
        for (BackendFactory factory : TestBackends.of(false)) {
            checkCrypto(factory, 23, false);
            checkCrypto(factory, 19, false);
        }
    }

    private static byte[] random(int size) {
        byte[] bytes = new byte[size];
        new Random(size).nextBytes(bytes);
        return bytes;
    }

    private static void checkCrypto(BackendFactory factory, int sdk, boolean is64Bit) throws GeneralSecurityException {
        File file = new File("src/main/resources/android/sdk" + sdk + "/lib" + (is64Bit ? "64" : "") + "/libcrypto.so");
        try (AndroidApp app = AndroidApp.builder(file).setSdk(sdk).addBackendFactory(factory).open()) {
            app.load();
            Memory memory = app.getEmulator().getMemory();
            byte[] data = random(1000);
            byte[] key = random(16);
            byte[] iv = random(12);
            UnidbgPointer input = memory.malloc(data.length, false).getPointer();
            input.write(data);
            UnidbgPointer output = memory.malloc(data.length + 32, false).getPointer();
            String name = factory.getClass().getSimpleName() + ", sdk " + sdk + ", " + is64Bit + " ";
            for (String digest : new String[]{"SHA1", "SHA256", "SHA512"}) {
                app.call(digest, input, data.length, output);
                byte[] expected = MessageDigest.getInstance(digest.replace("SHA", "SHA-")).digest(data);
                assertArrayEquals(name + digest, expected, output.getByteArray(0, expected.length));
            }
            SecretKeySpec keySpec = new SecretKeySpec(key, "AES");
            Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, new IvParameterSpec(Arrays.copyOf(iv, 16)));
            assertArrayEquals(name + "CBC", cipher.doFinal(data), encrypt(app, "EVP_aes_128_cbc", key, Arrays.copyOf(iv, 16), input, data.length, output, 0));
            cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, new GCMParameterSpec(128, iv));
            assertArrayEquals(name + "GCM", cipher.doFinal(data), encrypt(app, "EVP_aes_128_gcm", key, iv, input, data.length, output, 16));
        }
    }

    private static final int EVP_CTRL_GCM_GET_TAG = 0x10;

    private static byte[] encrypt(AndroidApp app, String cipher, byte[] key, byte[] iv, UnidbgPointer input, int length, UnidbgPointer output, int tagLength) {
        CallResult context = app.call("EVP_CIPHER_CTX_new"), type = app.call(cipher);
        UnidbgPointer written = app.getEmulator().getMemory().malloc(4, false).getPointer();
        assertEquals(1, app.call("EVP_EncryptInit_ex", context, type, null, key, iv).intValue());
        assertEquals(1, app.call("EVP_EncryptUpdate", context, output, written, input, length).intValue());
        int size = written.getInt(0);
        assertEquals(1, app.call("EVP_EncryptFinal_ex", context, output.share(size), written).intValue());
        size += written.getInt(0);
        if (tagLength > 0) {
            assertEquals(1, app.call("EVP_CIPHER_CTX_ctrl", context, EVP_CTRL_GCM_GET_TAG, tagLength, output.share(size)).intValue());
        }
        return output.getByteArray(0, size + tagLength);
    }
}
