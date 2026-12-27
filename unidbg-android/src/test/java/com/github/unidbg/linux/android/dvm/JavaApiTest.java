package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.linux.android.AndroidApp;
import com.github.unidbg.linux.android.dvm.apk.SplitApkTest;
import org.apache.commons.io.FileUtils;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.util.Collections;

import static org.junit.Assert.assertEquals;

/**
 * Native code that uses classes of Java and Android, with no harness at all. The functions are in
 * src/test/native/android/java_api.c, and {@link BuiltInJniTest} has more of the classes.
 */
public class JavaApiTest {

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    private void check(int function) throws IOException {
        for (int sdk : new int[]{19, 23, 36}) {
            for (boolean is64Bit : new boolean[]{true, false}) {
                if (is64Bit ? sdk >= 23 : sdk <= 23) {
                    check(function, sdk, is64Bit);
                }
            }
        }
    }

    private void check(int function, int sdk, boolean is64Bit) throws IOException {
        String library = (is64Bit ? "arm64-v8a" : "armeabi-v7a") + "/libjava_api.so";
        byte[] data = FileUtils.readFileToByteArray(new File("src/test/native/android/libs", library));
        File apk = SplitApkTest.create(new File(folder.newFolder(), "base.apk"), "no_resources", Collections.singletonMap("lib/" + library, data));
        for (BackendFactory factory : TestBackends.of(is64Bit)) {
            try (AndroidApp app = AndroidApp.builder(apk).addBackendFactory(factory).setSdk(sdk).setRootDir(folder.newFolder()).open()) {
                app.loadLibrary("java_api");
                for (int way = 0; way < 3; way++) { // to pass arguments
                    FileUtils.deleteQuietly(new File(app.getEmulator().getFileSystem().getRootDir(), "data/data/com.github.unidbg.noresources/files/new"));
                    int line = app.callJni("com/github/unidbg/JavaApi", "run(II)I", function, way);
                    assertEquals(factory.getClass().getSimpleName() + ", sdk " + sdk + ", 64-bit: " + is64Bit + ", way " + way, 0, line);
                }
            }
        }
    }

    @Test
    public void sign() throws IOException {
        check(0);
    }

    @Test
    public void exceptions() throws IOException {
        check(1);
    }

    @Test
    public void context() throws IOException {
        check(2);
    }

    @Test
    public void clocks() throws IOException {
        check(3);
    }

    @Test
    public void preferences() throws IOException {
        check(4);
    }

}
