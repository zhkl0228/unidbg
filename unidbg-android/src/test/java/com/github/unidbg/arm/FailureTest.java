package com.github.unidbg.arm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.CodeHook;
import com.github.unidbg.arm.backend.UnHook;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.android.dvm.AbstractJni;
import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.DalvikModule;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.VM;
import com.github.unidbg.linux.android.dvm.VarArg;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Test;
import unicorn.Arm64Const;
import unicorn.UnicornConst;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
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
    public void invalidAccess64() throws IOException {
        invalidAccess(true);
    }

    @Test
    public void invalidAccess32() throws IOException {
        invalidAccess(false);
    }

    @Test
    public void jniOnLoad() throws IOException {
        for (BackendFactory factory : TestBackends.of(true)) {
            jniOnLoad(factory);
        }
    }

    private void invalidAccess(boolean is64Bit) throws IOException {
        for (BackendFactory factory : TestBackends.of(is64Bit)) {
            AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
            try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
                int page = emulator.getPageSize();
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

    private static final int[] LOAD64 = {0xb9400000, 0xd65f03c0}; // ldr w0, [x0]; ret
    private static final int[] LOAD32 = {0xe5900000, 0xe12fff1e}; // ldr r0, [r0]; bx lr

    @Test
    public void revokedPermission64() throws IOException {
        revokedPermission(true);
    }

    @Test
    public void revokedPermission32() throws IOException {
        revokedPermission(false);
    }

    private static void fails(AndroidEmulator emulator, String message, long address) {
        assertNotNull(message, emulator.getFailure());
        String failure = emulator.getFailure().getMessage();
        assertTrue(failure, failure.contains(message) && failure.contains("address=0x" + Long.toHexString(address)));
    }

    /** Code that ran before does what it may no more. */
    private void revokedPermission(boolean is64Bit) throws IOException {
        for (BackendFactory factory : TestBackends.of(is64Bit)) {
            AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
            try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
                Memory memory = emulator.getMemory();
                int page = emulator.getPageSize();
                UnidbgPointer store = memory.mmap(page, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC);
                UnidbgPointer load = memory.mmap(page, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC);
                UnidbgPointer data = memory.mmap(page, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
                store.write(0, is64Bit ? STORE64 : STORE32, 0, 2);
                load.write(0, is64Bit ? LOAD64 : LOAD32, 0, 2);

                Module.emulateFunction(emulator, store.peer, data, 7);
                assertEquals(7, Module.emulateFunction(emulator, load.peer, data).intValue());

                assertEquals(0, memory.mprotect(data.peer, page, UnicornConst.UC_PROT_READ));
                Module.emulateFunction(emulator, store.peer, data, 8);
                fails(emulator, "Write to write-protected memory", data.peer);
                assertEquals(7, Module.emulateFunction(emulator, load.peer, data).intValue());

                assertEquals(0, memory.mprotect(data.peer, page, UnicornConst.UC_PROT_NONE));
                Module.emulateFunction(emulator, load.peer, data);
                fails(emulator, "Read from non-readable memory", data.peer);

                assertEquals(0, memory.mprotect(data.peer, page, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE));
                Module.emulateFunction(emulator, store.peer, data, 9);
                assertEquals(9, Module.emulateFunction(emulator, load.peer, data).intValue());

                assertEquals(0, memory.mprotect(load.peer, page, UnicornConst.UC_PROT_READ));
                Module.emulateFunction(emulator, load.peer, data);
                fails(emulator, "Fetch from non-executable memory", load.peer);
            }
        }
    }

    private static final long TAG = 0xb4L << 56;
    private static final int[] CALL64 = {0xa9bf7bfd, 0xd63f0020, 0x91000400, 0xa8c17bfd, 0xd65f03c0}; // stp x29, x30, [sp, #-0x10]!; blr x1; add x0, x0, #1; ldp x29, x30, [sp], #0x10; ret

    private static final int[] ADDRESS64 = {0x10000000, 0xd65f03c0}; // adr x0, #0; ret

    /** 64-bit code has the top byte of an address for itself, and a failure tells the address without it. */
    @Test
    public void taggedAddress() throws IOException {
        for (BackendFactory factory : TestBackends.of(true)) {
            try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
                Memory memory = emulator.getMemory();
                int page = emulator.getPageSize();
                UnidbgPointer code = memory.mmap(page, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC);
                UnidbgPointer data = memory.mmap(page, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
                code.write(0, STORE64, 0, 2);
                code.write(8, LOAD64, 0, 2);
                code.write(16, CALL64, 0, 5);
                code.write(40, ADDRESS64, 0, 2);

                Module.emulateFunction(emulator, code.peer, data.peer | TAG, 7);
                assertNull(emulator.getFailure());
                assertEquals(7, data.getInt(0));
                assertEquals(8, Module.emulateFunction(emulator, code.peer + 16, data.peer | TAG, code.peer + 8 | TAG).intValue());
                assertNull(emulator.getFailure());

                long address = Module.emulateFunction(emulator, code.peer + 16, 0, code.peer + 40 | TAG).longValue();
                assertEquals("the pc has no tag", code.peer + 41, address);
                List<Long> addresses = new ArrayList<>();
                emulator.getBackend().hook_add_new(new CodeHook() {
                    @Override
                    public void hook(Backend backend, long address, int size, Object user) {
                        addresses.add(address - code.peer);
                        assertEquals(address, backend.reg_read(Arm64Const.UC_ARM64_REG_PC).longValue());
                    }
                    @Override
                    public void onAttach(UnHook unHook) {
                    }
                    @Override
                    public void detach() {
                    }
                }, code.peer + 40, code.peer + 47, null);
                Module.emulateFunction(emulator, code.peer + 16, 0, code.peer + 40 | TAG);
                assertNull(emulator.getFailure());
                assertEquals(Arrays.asList(40L, 44L), addresses);

                Module.emulateFunction(emulator, code.peer, 0x10 | TAG, 7);
                fails(emulator, "", 0x10);
                Module.emulateFunction(emulator, code.peer, code.peer + 8 | TAG, 7);
                fails(emulator, "Write to write-protected memory", code.peer + 8);
                Module.emulateFunction(emulator, code.peer + 16, data.peer, 0x20 | TAG);
                fails(emulator, "", 0x20);
                assertEquals(7, Module.emulateFunction(emulator, code.peer + 8, data.peer | TAG).intValue());
                assertNull(emulator.getFailure());
            }
        }
    }

    private void jniOnLoad(BackendFactory factory) throws IOException {
        try (AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(factory).build()) {
            emulator.getMemory().setLibraryResolver(new AndroidResolver(23));
            VM vm = emulator.createDalvikVM();
            vm.setJni(new AbstractJni() {
                @Override
                public DvmObject<?> callStaticObjectMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
                    throw new UnsupportedOperationException(signature);
                }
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
