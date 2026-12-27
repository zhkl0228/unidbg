package org.telegram.messenger;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.KvmFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.utils.Inspector;
import junit.framework.TestCase;

import java.io.File;

/**
 * mvn test -Dmaven.test.skip=false -Dtest=org.telegram.messenger.Utilities32
 */
public class Utilities32 extends TestCase {

    private static final String UTILITIES = "org/telegram/messenger/Utilities";

    private final AndroidApp app;
    private final AndroidEmulator emulator;

    public Utilities32() {
        File file = new File("src/test/resources/example_binaries/armeabi-v7a/libtmessages.29.so");
        app = AndroidApp.builder(file.canRead() ? file : new File("unidbg-android", file.getPath()))
                .addBackendFactory(new DynarmicFactory(true))
                .addBackendFactory(new KvmFactory(true))
                .addBackendFactory(new Unicorn2Factory(true))
                .open();
        emulator = app.getEmulator();
        System.out.println("backend=" + emulator.getBackend());
        app.setVerbose(true);
        app.load();
    }

    private void destroy() {
        app.close();
        System.out.println("destroy");
    }

    public void test() {
        this.aesCbcEncryptionByteArray();
        this.aesCtrDecryptionByteArray();
        this.pbkdf2();
    }

    @Override
    protected void tearDown() throws Exception {
        super.tearDown();

        destroy();
    }

    public static void main(String[] args) {
        Utilities32 test = new Utilities32();

        test.aesCbcEncryptionByteArray();
        test.aesCtrDecryptionByteArray();
        test.pbkdf2();

        test.destroy();
    }

    private void aesCbcEncryptionByteArray() {
        long start = System.currentTimeMillis();
        byte[] data = new byte[16];
        byte[] key = new byte[32];
        byte[] iv = new byte[16];
        app.callJni(UTILITIES, "aesCbcEncryptionByteArray([B[B[BIIII)V", data, key, iv, 0, data.length, 0, 0);
        Inspector.inspect(data, "aesCbcEncryptionByteArray offset=" + (System.currentTimeMillis() - start) + "ms");
    }

    private void aesCtrDecryptionByteArray() {
        long start = System.currentTimeMillis();
        byte[] data = new byte[16];
        byte[] key = new byte[32];
        byte[] iv = new byte[16];
        app.callJni(UTILITIES, "aesCtrDecryptionByteArray([B[B[BIII)V", data, key, iv, 0, data.length, 0);
        Inspector.inspect(data, "[" + emulator.getBackend() + "]aesCtrDecryptionByteArray offset=" + (System.currentTimeMillis() - start) + "ms");
    }

    private void pbkdf2() {
        Backend backend = emulator.getBackend();
        byte[] password = "123456".getBytes();
        byte[] salt = new byte[8];
        byte[] dst = new byte[64];
        for (int i = 0; i < 3; i++) {
            long start = System.currentTimeMillis();
            app.callJni(UTILITIES, "pbkdf2([B[B[BI)V", password, salt, dst, 100000);
            Inspector.inspect(dst, String.format("pbkdf2 offset=%dms, allocatedSize=0x%x, residentSize=0x%x", System.currentTimeMillis() - start, backend.getMemAllocatedSize(), backend.getMemResidentSize()));
        }
    }

}
