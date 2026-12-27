package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.linux.android.AndroidApp;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;

import static org.junit.Assert.assertEquals;

/**
 * JNI in more than one thread. The functions are in src/test/native/android/jni_threads.c.
 */
public class JniThreadsTest {

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    private void check(int function) throws IOException {
        for (boolean is64Bit : new boolean[]{true, false}) {
            File library = new File("src/test/native/android/libs/" + (is64Bit ? "arm64-v8a" : "armeabi-v7a") + "/libjni_threads.so");
            for (BackendFactory factory : TestBackends.of(is64Bit)) {
                try (AndroidApp app = AndroidApp.builder(library).addBackendFactory(factory).setRootDir(folder.newFolder()).open()) {
                    app.load();
                    int line = app.callJni("com/github/unidbg/JniThreads", "run(I)I", function);
                    assertEquals(factory.getClass().getSimpleName() + ", 64-bit: " + is64Bit, 0, line);
                }
            }
        }
    }

    @Test
    public void attach() throws IOException {
        check(0);
    }

    @Test
    public void monitors() throws IOException {
        check(1);
    }

    @Test
    public void sameObjects() throws IOException {
        check(2);
    }

}
