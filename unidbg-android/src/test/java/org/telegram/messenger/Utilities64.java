package org.telegram.messenger;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.arm.backend.*;
import com.github.unidbg.debugger.McpTool;
import com.github.unidbg.debugger.McpToolkit;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.utils.Inspector;
import junit.framework.TestCase;

import java.io.File;

/**
 * mvn test -Dmaven.test.skip=false -Dtest=org.telegram.messenger.Utilities64
 */
public class Utilities64 extends TestCase {

    private static final String UTILITIES = "org/telegram/messenger/Utilities";

    private final AndroidApp app;
    private final AndroidEmulator emulator;

    public Utilities64() {
        File file = new File("src/test/resources/example_binaries/arm64-v8a/libtmessages.29.so");
        app = AndroidApp.builder(file.canRead() ? file : new File("unidbg-android", file.getPath()))
                .addBackendFactory(new HypervisorFactory(true))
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

    private void runArgs() throws Exception {
        McpToolkit toolkit = new McpToolkit();
        toolkit.addTool(new McpTool() {
            @Override public String name() { return "aesCbc"; }
            @Override public String description() { return "Run AES-CBC encryption on input data"; }
            @Override public String[] paramNames() { return new String[]{"input"}; }
            @Override public void execute(String[] params) {
                byte[] input = params.length > 0 ? params[0].getBytes() : new byte[16];
                aesCbcEncryptionByteArray(input);
            }
        });
        toolkit.addTool(new McpTool() {
            @Override public String name() { return "aesCtr"; }
            @Override public String description() { return "Run AES-CTR decryption on input data"; }
            @Override public String[] paramNames() { return new String[]{"input"}; }
            @Override public void execute(String[] params) {
                byte[] input = params.length > 0 ? params[0].getBytes() : new byte[16];
                aesCtrDecryptionByteArray(input);
            }
        });
        toolkit.addTool(new McpTool() {
            @Override public String name() { return "pbkdf2"; }
            @Override public String description() { return "Run PBKDF2 key derivation"; }
            @Override public String[] paramNames() { return new String[]{"password", "iterations"}; }
            @Override public void execute(String[] params) {
                String password = params.length > 0 ? params[0] : "123456";
                int iterations = params.length > 1 ? Integer.parseInt(params[1]) : 100000;
                pbkdf2(password.getBytes(), iterations);
            }
        });
        toolkit.setDefaultTool("pbkdf2");
        toolkit.run(emulator.attach());
    }

    public static void main(String[] args) throws Exception {
        final Utilities64 test = new Utilities64();

        Thread thread = new Thread(test::pbkdf2);
        thread.start();
        thread.join();

        test.aesCbcEncryptionByteArray();
        test.aesCtrDecryptionByteArray();
        test.pbkdf2();

        test.runArgs();

        test.destroy();
    }

    private void aesCbcEncryptionByteArray() {
        aesCbcEncryptionByteArray(new byte[16]);
    }

    private void aesCbcEncryptionByteArray(byte[] data) {
        long start = System.currentTimeMillis();
        byte[] key = new byte[32];
        byte[] iv = new byte[16];
        app.callJni(UTILITIES, "aesCbcEncryptionByteArray([B[B[BIIII)V", data, key, iv, 0, data.length, 0, 0);
        Inspector.inspect(data, "aesCbcEncryptionByteArray offset=" + (System.currentTimeMillis() - start) + "ms");
    }

    private void aesCtrDecryptionByteArray() {
        aesCtrDecryptionByteArray(new byte[16]);
    }

    private void aesCtrDecryptionByteArray(byte[] data) {
        long start = System.currentTimeMillis();
        byte[] key = new byte[32];
        byte[] iv = new byte[16];
        app.callJni(UTILITIES, "aesCtrDecryptionByteArray([B[B[BIII)V", data, key, iv, 0, data.length, 0);
        Inspector.inspect(data, "[" + emulator.getBackend() + "]aesCtrDecryptionByteArray offset=" + (System.currentTimeMillis() - start) + "ms");
    }

    private void pbkdf2() {
        pbkdf2("123456".getBytes(), 100000);
    }

    private void pbkdf2(byte[] password, int iterations) {
        byte[] salt = new byte[8];
        byte[] dst = new byte[64];
        long start = System.currentTimeMillis();
        app.callJni(UTILITIES, "pbkdf2([B[B[BI)V", password, salt, dst, iterations);
        Backend backend = emulator.getBackend();
        Inspector.inspect(dst, String.format("[%s]pbkdf2 offset=%sms, allocatedSize=0x%x, residentSize=0x%x, backend=%s", Thread.currentThread().getName(), System.currentTimeMillis() - start, backend.getMemAllocatedSize(), backend.getMemResidentSize(), backend));
    }

}
