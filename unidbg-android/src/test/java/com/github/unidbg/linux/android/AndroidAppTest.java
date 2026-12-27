package com.github.unidbg.linux.android;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.CallResult;
import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.ARM32SyscallHandler;
import com.github.unidbg.linux.ARM64SyscallHandler;
import com.github.unidbg.linux.android.dvm.AbstractJni;
import com.github.unidbg.linux.android.dvm.BaseVM;
import com.github.unidbg.linux.android.dvm.DvmClass;
import com.github.unidbg.linux.android.dvm.DvmObject;
import com.github.unidbg.linux.android.dvm.JniException;
import com.github.unidbg.linux.android.dvm.VarArg;
import com.github.unidbg.linux.android.dvm.apk.SplitApkTest;
import com.github.unidbg.linux.file.ByteArrayFileIO;
import com.github.unidbg.memory.SvcMemory;
import com.github.unidbg.unix.UnixSyscallHandler;
import net.fornwall.jelf.ElfFile;
import net.fornwall.jelf.ElfSegment;
import org.apache.commons.io.FileUtils;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import unicorn.Arm64Const;
import unicorn.ArmConst;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

/**
 * What {@link AndroidApp} finds out and sets up. The functions are in src/test/native/android/app.c
 */
public class AndroidAppTest extends AbstractJni {

    private static final String PACKAGE = "com.github.unidbg.noresources"; // of the sample no_resources
    private static final String ARM64 = "arm64-v8a", ARM = "armeabi-v7a";

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    @Override
    public int callStaticIntMethod(BaseVM vm, DvmClass dvmClass, String signature, VarArg varArg) {
        return "com/github/unidbg/App->next(I)I".equals(signature) ? varArg.getIntArg(0) + 1 : super.callStaticIntMethod(vm, dvmClass, signature, varArg);
    }

    /** A system call that Linux does not have. */
    private static boolean answer(Emulator<?> emulator, int NR, int register) {
        if (NR != 1000) {
            return false;
        }
        emulator.getBackend().reg_write(register, 4711);
        return true;
    }

    private static class Handler64 extends ARM64SyscallHandler {
        Handler64(SvcMemory svcMemory) {
            super(svcMemory);
        }
        @Override
        protected boolean handleUnknownSyscall(Emulator<?> emulator, int NR) {
            return answer(emulator, NR, Arm64Const.UC_ARM64_REG_X0);
        }
    }

    private static class Handler32 extends ARM32SyscallHandler {
        Handler32(SvcMemory svcMemory) {
            super(svcMemory);
        }
        @Override
        protected boolean handleUnknownSyscall(Emulator<?> emulator, int NR) {
            return answer(emulator, NR, ArmConst.UC_ARM_REG_R0);
        }
    }

    /** With a newer NDK a program has no such array, and only a flag tells that it is one. */
    @Test
    public void programWithoutPreInitArray() throws IOException {
        for (String abi : new String[]{ARM64, ARM}) {
            boolean is64Bit = ARM64.equals(abi);
            ByteBuffer data = ByteBuffer.wrap(FileUtils.readFileToByteArray(binary(abi, "app_program"))).order(ByteOrder.LITTLE_ENDIAN);
            ElfFile elfFile = ElfFile.fromBuffer(data.duplicate().order(ByteOrder.LITTLE_ENDIAN));
            int size = is64Bit ? 8 : 4;
            int removed = 0;
            for (int i = 0; i < elfFile.num_ph; i++) {
                ElfSegment segment = elfFile.getProgramHeader(i);
                for (long offset = segment.offset; segment.type == ElfSegment.PT_DYNAMIC && offset < segment.offset + segment.file_size; offset += 2 * size) {
                    int tag = data.getInt((int) offset);
                    if (tag == 32 || tag == 33) { // DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ
                        data.putInt((int) offset, 21); // DT_DEBUG
                        removed++;
                    }
                }
            }
            assertEquals(2, removed);
            File program = new File(folder.newFolder(), "app_program");
            FileUtils.writeByteArrayToFile(program, data.array());
            check(program, is64Bit, null, app -> assertEquals(111, app.run("auxv")));
        }
    }

    private static File binary(String abi, String name) {
        return new File("src/test/native/android/libs/" + abi, name);
    }

    private File createApk(String name, String... abis) throws IOException {
        Map<String, byte[]> files = new HashMap<>();
        for (String abi : abis) {
            files.put("lib/" + abi + "/libapp.so", FileUtils.readFileToByteArray(binary(abi, "libapp.so")));
        }
        return SplitApkTest.create(folder.newFile(name), "no_resources", files);
    }

    private interface Check {
        void check(AndroidApp app) throws IOException;
    }

    /**
     * @param options what to set, or null
     */
    private void check(File file, boolean is64Bit, Function<AndroidApp.Builder, AndroidApp.Builder> options, Check check) throws IOException {
        for (BackendFactory factory : TestBackends.of(is64Bit)) {
            Function<SvcMemory, UnixSyscallHandler<AndroidFileIO>> handler = is64Bit ? Handler64::new : Handler32::new;
            AndroidApp.Builder builder = AndroidApp.builder(file).addBackendFactory(factory).setRootDir(folder.newFolder()).setSyscallHandler(handler);
            try (AndroidApp app = (options == null ? builder : options.apply(builder)).open()) {
                AndroidEmulator emulator = app.getEmulator();
                assertEquals(is64Bit, emulator.is64Bit());
                app.setJni(this);
                app.setPropertyProvider(key -> "test.app".equals(key) ? "here" : null);
                app.addIOResolver((emulator1, path, oflags) -> "/data/local/tmp/app.txt".equals(path) ?
                        FileResult.<AndroidFileIO>success(new ByteArrayFileIO(oflags, path, "from Java\0".getBytes(StandardCharsets.UTF_8))) : null);
                check.check(app);
            }
        }
    }

    private static void checkEnvironment(AndroidApp app, Module module, String processName) {
        assertEquals(111111, module.callFunction(app.getEmulator(), "environment", processName).intValue());
    }

    private void checkApk(File apk, boolean is64Bit, Function<AndroidApp.Builder, AndroidApp.Builder> options) throws IOException {
        check(apk, is64Bit, options, app -> checkEnvironment(app, app.loadLibrary("app"), PACKAGE));
    }

    @Test
    public void apk() throws IOException {
        checkApk(createApk("app64.apk", ARM64), true, null);
        checkApk(createApk("app32.apk", ARM), false, null);
        File both = createApk("both.apk", ARM, ARM64);
        checkApk(both, true, null);
        checkApk(both, false, builder -> builder.set64Bit(false));
    }

    @Test
    public void split() throws IOException {
        File base = createApk("base.apk");
        createApk("split_config.armeabi_v7a.apk", ARM);
        checkApk(base, false, null);
        createApk("split_config.arm64_v8a.apk", ARM64);
        checkApk(base, true, null);
    }

    @Test
    public void unpacked() throws IOException {
        File dir = folder.newFolder("unpacked");
        FileUtils.copyFile(binary(ARM64, "libapp.so"), new File(dir, "lib/arm64-v8a/libapp.so"));
        check(dir, true, builder -> builder.setProcessName("com.example"), app -> checkEnvironment(app, app.loadLibrary("app"), "com.example"));
    }

    @Test
    public void library() throws IOException {
        for (String abi : new String[]{ARM64, ARM}) {
            check(binary(abi, "libapp.so"), ARM64.equals(abi), null, app -> checkEnvironment(app, app.load(), "libapp.so"));
        }
        check(binary(ARM64, "libapp.so"), true, builder -> builder.setSdk(36).setProcessName("com.example"), app -> checkEnvironment(app, app.load(), "com.example"));
    }

    /** The APK has the names, and the library is from elsewhere. */
    @Test
    public void libraryWithApk() throws IOException {
        check(createApk("app.apk"), true, builder -> builder.set64Bit(true), app -> checkEnvironment(app, app.loadLibrary(binary(ARM64, "libapp.so")), PACKAGE));
    }

    @Test
    public void program() throws IOException {
        checkProgram("app_program", null);
    }

    /**
     * It is not position-independent, which the linker takes until Android 4.4.
     */
    @Test
    public void fixedProgram() throws IOException {
        checkProgram("app_fixed_program", null);
        checkProgram("app_fixed_program", builder -> builder.setSdk(19));
    }

    private void checkProgram(String name, Function<AndroidApp.Builder, AndroidApp.Builder> options) throws IOException {
        for (String abi : options == null ? new String[]{ARM64, ARM} : new String[]{ARM}) {
            check(binary(abi, name), ARM64.equals(abi), options, app -> {
                assertEquals(11, app.run("-v", "a.txt"));
                assertEquals(5, app.run("exit"));
                assertEquals(6, app.run("thread"));
                assertEquals(111, app.run("auxv"));
                assertEquals(1, app.run("init"));
                assertEquals(11, app.run("base"));
                IllegalStateException failure = assertThrows(IllegalStateException.class, () -> app.run("crash"));
                assertNotNull(failure.getCause());
            });
        }
    }

    /**
     * It has no linker, and relocates itself. The one that is not position-independent has to be at its addresses.
     */
    @Test
    public void staticProgram() throws IOException {
        for (String abi : new String[]{ARM64, ARM}) {
            for (String name : new String[]{"static_program", "static_pie_program"}) {
                check(binary(abi, name), ARM64.equals(abi), null, app -> assertEquals(11, app.run("first", "second")));
            }
        }
    }

    /**
     * To run a program the kernel only looks at the segments.
     */
    @Test
    public void programWithoutSections() throws IOException {
        for (String abi : new String[]{ARM64, ARM}) {
            boolean is64Bit = ARM64.equals(abi);
            byte[] elf = FileUtils.readFileToByteArray(binary(abi, "static_pie_program"));
            ByteBuffer header = ByteBuffer.wrap(elf).order(ByteOrder.LITTLE_ENDIAN);
            if (is64Bit) {
                header.putLong(0x28, 0); // e_shoff
            } else {
                header.putInt(0x20, 0);
            }
            header.putInt(is64Bit ? 0x3c : 0x30, 0); // e_shnum and e_shstrndx
            File program = new File(folder.newFolder(), "program");
            FileUtils.writeByteArrayToFile(program, elf);
            check(program, is64Bit, null, app -> assertEquals(11, app.run("first", "second")));
        }
    }

    private static void checkCalls(AndroidApp app) {
        byte[] bytes = {1, 2, (byte) 200}, large = new byte[0x20000];
        large[large.length - 1] = 5;
        assertEquals(3 + 0x100000000L + 1 + 4 + 1 + 203, app.call("mixed", 3, 0x100000000L, true, "text", bytes, bytes.length, null).longValue());
        assertArrayEquals(new byte[]{2, 3, (byte) 201}, bytes);
        assertEquals(5, app.call("mixed", 0, 0L, false, "", large, large.length, large).intValue());
        assertEquals(1, large[0]);
        assertEquals(6, large[large.length - 1]);
        assertEquals(4.5, app.call("scale", 1.75, 2f, 1).doubleValue(), 0);
        assertEquals(1.25f, app.call("half", 2.5f).floatValue(), 0);
        CallResult greeting = app.call("greeting", "J\u00f6rg");
        assertEquals("Hello, J\u00f6rg", greeting.getString());
        assertArrayEquals("Hello".getBytes(StandardCharsets.UTF_8), greeting.getBytes(5));
        CallResult nothing = app.call("greeting", (Object) null);
        assertNull(nothing.getPointer());
        assertNull(nothing.getString());
        Module module = app.getModule();
        long offset = module.findSymbolByName("greeting", false).getAddress() - module.base;
        assertEquals("Hello, you", app.call(offset, "you").getString());
        assertEquals("Hello, you", app.call(module, offset, "you").getString());
        assertEquals(7, app.call("strlen", "library").intValue()); // of what the module needs

        String message = assertThrows(IllegalArgumentException.class, () -> app.call("no_such_function")).getMessage();
        assertTrue(message, message.contains("no_such_function"));
        IllegalStateException failure = assertThrows(IllegalStateException.class, () -> app.call("crash"));
        assertTrue(failure.getMessage(), failure.getMessage().startsWith("crash failed: ") && failure.getCause() != null);
        failure = assertThrows(IllegalStateException.class, () -> app.call("end_in_thread", 9));
        assertEquals("end_in_thread ended the process with status 9", failure.getMessage());
        assertEquals("Hello, again", app.call("greeting", "again").getString());
    }

    @Test
    public void calls() throws IOException {
        for (String abi : new String[]{ARM64, ARM}) {
            check(binary(abi, "libapp.so"), ARM64.equals(abi), null, app -> {
                assertThrows(IllegalStateException.class, app::getModule);
                app.load();
                checkCalls(app);
            });
        }
    }

    @Test
    public void jniCalls() throws IOException {
        for (String abi : new String[]{ARM64, ARM}) {
            check(binary(abi, "libapp.so"), ARM64.equals(abi), null, app -> {
                app.load();
                checkJniCalls(app);
            });
        }
        check(binary(ARM64, "libapp.so"), true, builder -> builder.setSdk(36), app -> {
            app.load();
            checkJniCalls(app);
        });
    }

    private static final String APP = "com/github/unidbg/App";

    private static void checkJniCalls(AndroidApp app) {
        byte[] bytes = {1, -2};
        int[] ints = {3, -4};
        String description = app.callJni(APP, "describe(ZBCSIJFDLjava/lang/String;[B[I)Ljava/lang/String;", true, (byte) -5, 'x', (short) -300, 70000, 0x100000000L, 1.25f, 2.125, "J\u00f6rg", bytes, ints);
        assertEquals("1 -5 x -300 70000 4294967296 1.25 2.125 J\u00f6rg -2 -4", description);
        assertArrayEquals(new byte[]{100, -2}, bytes);
        assertArrayEquals(new int[]{100000, -4}, ints);

        boolean not = app.callJni(APP, "not(Z)Z", true);
        assertFalse(not);
        assertEquals((byte) -128, (Object) app.callJni(APP, "nextByte(B)B", (byte) 127));
        assertEquals('b', (Object) app.callJni(APP, "nextChar(C)C", 'a'));
        assertEquals((short) -32768, (Object) app.callJni(APP, "nextShort(S)S", (short) 32767));
        assertEquals(-1, (Object) app.callJni(APP, "nextInt(I)I", -2));
        assertEquals(6L, (Object) app.callJni(APP, "nextLong(IJ)J", 0, 5)); // an int for a long
        assertEquals(1.5f, (Object) app.callJni(APP, "nextFloat(F)F", 0.5));
        assertEquals(4d, (Object) app.callJni(APP, "nextDouble(ID)D", 0, 3));

        assertArrayEquals(new byte[]{1, 2, 3}, app.<byte[]>callJni(APP, "copy([B)[B", (Object) new byte[]{1, 2, 3}));
        assertNull(app.callJni(APP, "same(Ljava/lang/Object;)Ljava/lang/Object;", (Object) null));
        DvmObject<?> object = app.getVM().resolveClass(APP).newObject("value");
        assertSame(object, app.callJni(APP, "same(Ljava/lang/Object;)Ljava/lang/Object;", object));
        for (Object value : new Object[]{Collections.singletonMap("key", new byte[1]), 70000}) {
            DvmObject<?> same = app.callJni(APP, "same(Ljava/lang/Object;)Ljava/lang/Object;", value);
            assertSame(value, same.getValue());
            assertEquals(value.getClass().getName(), same.getObjectType().getName());
        }
        assertSame(object, object.callJni("itself()Lcom/github/unidbg/App;"));
        assertSame(object.getObjectType(), app.callJni(APP, "itself()Lcom/github/unidbg/App;"));

        JniException thrown = assertThrows(JniException.class, () -> app.callJni(APP, "refuse(Ljava/lang/String;)V", "no"));
        assertEquals("com.github.unidbg.App->refuse(Ljava/lang/String;)V throws java.lang.SecurityException: no", thrown.getMessage());
        assertEquals("java/lang/SecurityException", thrown.getThrowable().getObjectType().getClassName());
        IllegalStateException failure = assertThrows(IllegalStateException.class, () -> app.callJni(APP, "callMissing()V"));
        assertTrue(failure.getMessage(), failure.getMessage().contains("com/github/unidbg/App->missing()V"));
        assertThrows(IllegalArgumentException.class, () -> app.callJni(APP, "not(Z)Z"));
        assertThrows(IllegalArgumentException.class, () -> app.callJni(APP, "not", true));
        assertNull(app.callJni(APP, "same(Ljava/lang/Object;)Ljava/lang/Object;", (Object) null)); // what was thrown is gone
    }

    /** It needs libandroid.so and libjnigraphics.so, which unidbg has in Java. */
    @Test
    public void virtualLibraries() throws Exception {
        PBEKeySpec spec = new PBEKeySpec("password".toCharArray(), "saltsalt".getBytes(StandardCharsets.UTF_8), 2, 512);
        byte[] expected = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(spec).getEncoded();
        for (String abi : new String[]{ARM64, ARM}) {
            check(new File("src/test/resources/example_binaries/" + abi, "libtmessages.29.so"), ARM64.equals(abi), null, app -> {
                Module module = app.load();
                for (String function : new String[]{"AAssetManager_open", "AndroidBitmap_getInfo"}) {
                    assertNotNull(function, module.findSymbolByName(function, true));
                }
                byte[] key = new byte[64];
                app.callJni("org/telegram/messenger/Utilities", "pbkdf2([B[B[BI)V", "password".getBytes(StandardCharsets.UTF_8), "saltsalt".getBytes(StandardCharsets.UTF_8), key, 2);
                assertArrayEquals(expected, key);
            });
        }
    }

    @Test
    public void rootDir() throws IOException {
        try (AndroidApp app = AndroidApp.open(createApk("app.apk", ARM64)); AndroidApp another = AndroidApp.open(binary(ARM, "libapp.so"))) {
            File root = app.getEmulator().getFileSystem().getRootDir(), anotherRoot = another.getEmulator().getFileSystem().getRootDir();
            assertEquals(PACKAGE, root.getName());
            assertEquals("libapp.so", anotherRoot.getName());
            assertEquals(root.getParentFile(), anotherRoot.getParentFile());
            assertTrue(root.isDirectory());
        }
    }

    @Test
    public void unknown() throws IOException {
        File empty = createApk("app.apk");
        String message = assertThrows(IllegalArgumentException.class, () -> AndroidApp.open(empty)).getMessage();
        assertTrue(message, message.contains("set64Bit"));
        File text = folder.newFile("text");
        FileUtils.writeStringToFile(text, "neither of them", StandardCharsets.UTF_8);
        message = assertThrows(IllegalArgumentException.class, () -> AndroidApp.open(text)).getMessage();
        assertTrue(message, message.contains("0x6e656974"));
    }

}
