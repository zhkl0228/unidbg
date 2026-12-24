package com.github.unidbg.arm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.AbstractJni;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Test;
import unicorn.UnicornConst;

import java.io.File;
import java.io.IOException;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * A failed call returns -1 only: the emulator tells why, and callJNI_OnLoad throws it.
 */
public class FailureTest {

    private static final int[] STORE64 = {0xb9000001, 0xd65f03c0}; // str w1, [x0]; ret
    private static final int[] STORE32 = {0xe5801000, 0xe12fff1e}; // str r1, [r0]; bx lr

    @Test
    public void testUnicorn2() throws IOException {
        invalidAccess(new Unicorn2Factory(false));
        jniOnLoad(new Unicorn2Factory(false));
    }

    @Test
    public void testDynarmic() throws IOException {
        invalidAccess(new DynarmicFactory(false));
        jniOnLoad(new DynarmicFactory(false));
    }

    private void invalidAccess(BackendFactory factory) throws IOException {
        for (boolean is64Bit : new boolean[]{true, false}) {
            AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
            try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
                int page = emulator.getPageAlign();
                UnidbgPointer code = emulator.getMemory().mmap(page, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC);
                UnidbgPointer data = emulator.getMemory().mmap(page, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
                code.write(0, is64Bit ? STORE64 : STORE32, 0, 2);

                Module.emulateFunction(emulator, code.peer, data, 7);
                assertEquals(7, data.getInt(0));
                assertNull(emulator.getFailure());

                Module.emulateFunction(emulator, code.peer, code.share(8), 7);
                String denied = emulator.getFailure().getMessage();
                assertTrue(denied, denied.contains("Write to write-protected memory") && denied.contains("address=0x" + Long.toHexString(code.peer + 8)));

                Module.emulateFunction(emulator, code.peer, 0x10, 7);
                String unmapped = emulator.getFailure().getMessage();
                assertTrue(unmapped, unmapped.contains("address=0x10"));

                Module.emulateFunction(emulator, code.peer, data, 8);
                assertNull(emulator.getFailure());
            }
        }
    }

    private void jniOnLoad(BackendFactory factory) throws IOException {
        try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
            emulator.getMemory().setLibraryResolver(new AndroidResolver(23));
            VM vm = emulator.createDalvikVM();
            vm.setJni(new AbstractJni() {
            });
            DalvikModule module = vm.loadLibrary(new File("src/test/resources/example_binaries/arm64-v8a/libjnidispatch.so"), false);
            try {
                module.callJNI_OnLoad(emulator);
                fail();
            } catch (IllegalStateException e) {
                assertSame(emulator.getFailure(), e.getCause());
                assertEquals(UnsupportedOperationException.class, e.getCause().getClass());
                assertTrue(e.getMessage(), e.getMessage().contains("java/lang/System->getProperty(Ljava/lang/String;)Ljava/lang/String;"));
            }
        }
    }
}
