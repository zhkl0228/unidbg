package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.hook.hookzz.Dobby;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.unix.ThreadJoinVisitor;
import com.sun.jna.Pointer;
import org.junit.Test;

import java.io.File;
import java.io.IOException;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * The system libraries of Android 16, see android16.cpp: what depends on its linker, and what Android 6 does not have.
 */
public class Android16Test extends NativeLibraryTest {

    public Android16Test() {
        super("android16");
    }

    @Test
    public void allocator() throws IOException {
        checkAndroid16(111111, "allocator");
    }

    @Test
    public void taggedPointers() throws IOException {
        checkAndroid16(1111, "tagged_pointers");
    }

    @Test
    public void threadLocals() throws IOException {
        checkAndroid16(1111, "thread_locals");
    }

    @Test
    public void threads() throws IOException {
        checkAndroid16(11111, "threads");
    }

    @Test
    public void locks() throws IOException {
        checkAndroid16(1111, "locks");
    }

    @Test
    public void exceptions() throws IOException {
        checkAndroid16(111, "exceptions");
    }

    @Test
    public void linker() throws IOException {
        checkAndroid16(1111111, "linker");
    }

    @Test
    public void standardStreams() throws IOException {
        checkAndroid16(1111111, "standard_streams");
    }

    @Test
    public void times() throws IOException {
        checkAndroid16(11111, "times");
    }

    @Test
    public void properties() throws IOException {
        checkAndroid16(1111, "properties");
    }

    @Test
    public void others() throws IOException {
        checkAndroid16(11111111, "others");
    }

    /** With and without {@link AndroidResolver#patchThread}, which runs a thread when it is created. */
    @Test
    public void patchedThread() throws IOException {
        checkAndroid16(111, "thread_result");
        for (BackendFactory factory : TestBackends.of(true)) {
            try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
                AndroidResolver resolver = new AndroidResolver(36);
                emulator.getMemory().setLibraryResolver(resolver);
                Module module = emulator.getMemory().load(new File("src/test/native/android/libs/arm64-v8a/libandroid16.so"));
                resolver.patchThread(emulator, Dobby.getInstance(emulator), new ThreadJoinVisitor() {
                    @Override
                    public boolean canJoin(Pointer start_routine, int threadId) {
                        return true;
                    }
                });
                assertEquals(111, module.callFunction(emulator, "thread_result").intValue());
            }
        }
    }

    /** In a directory pulled from a device, libcrypto.so is beside the libc.so of that device. */
    @Test
    public void libcBesideTheLibrary() throws IOException {
        for (int[] sdk : new int[][]{{36, 23}, {23, 36}}) { // of the files, and of the emulator
            for (BackendFactory factory : TestBackends.of(true)) {
                try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
                    emulator.getMemory().setLibraryResolver(new AndroidResolver(sdk[1]));
                    File dir = new File("src/main/resources/android/sdk" + sdk[0] + "/lib64");
                    emulator.getMemory().load(new File(dir, "libssl.so"));
                    Module libc = emulator.getMemory().findModule("libc.so"), crypto = emulator.getMemory().findModule("libcrypto.so");
                    assertEquals("libc.so is that of the emulator", sdk[1] == 36, libc.findSymbolByName("mallopt", false) != null);
                    assertEquals("libcrypto.so is the one beside the library", sdk[0] == 36, crypto.findSymbolByName("SHA512_256", false) != null);
                    assertTrue(libc.callFunction(emulator, "malloc", 30).longValue() != 0);
                }
            }
        }
    }

    @Test
    public void only64Bit() throws IOException {
        try (AndroidEmulator emulator = AndroidEmulatorBuilder.for32Bit().addBackendFactory(new Unicorn2Factory(false)).build()) {
            emulator.getMemory().setLibraryResolver(new AndroidResolver(36));
            fail();
        } catch (UnsupportedOperationException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("64-bit"));
        }
    }

}
