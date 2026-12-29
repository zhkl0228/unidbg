package com.github.unidbg.art;

import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.DynarmicFactory;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.Test;

import java.io.File;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeNotNull;

/**
 * An app whose code is in src/test/native/guest. The system is too large for every run, so -Dtest.system names the package or the
 * directory with its files, see {@link SystemImage#getFiles(File)}.
 */
public class ArtAppTest {

    private static final String SYSTEM = System.getProperty("test.system");
    private static final String GUEST = "com/example/Guest";

    private static ArtApp app;

    @BeforeClass
    public static void open() {
        assumeNotNull(SYSTEM);
        app = ArtApp.builder(new File("src/test/resources/guest.apk")).setSystem(new File(SYSTEM)).addBackendFactory(new DynarmicFactory(true)).open();
    }

    @AfterClass
    public static void close() throws Exception {
        if (app != null) {
            app.close();
        }
    }

    @Test
    public void nativeCode() {
        int[] numbers = {1, 2, 3};
        assertEquals("back 4, sum 6", app.callStatic(GUEST, "describe(Ljava/lang/String;[I)Ljava/lang/String;", "text", numbers));
        assertArrayEquals(new int[3], numbers);
    }

    /** The APK has a library with the name of one of the system, and native code sees only what it may. */
    @Test
    public void namespaces() {
        assertEquals(42, (int) app.callStatic(GUEST, "answer()I"));
        Module library = app.loadLibrary("crypto");
        assertEquals(42, app.call(library, library.findSymbolByName("answer").getAddress() - library.base).intValue());
        assertNotEquals(library, app.getEmulator().getMemory().findModule("libcrypto.so"));
        assertEquals(0b0011, (int) app.callStatic(GUEST, "accessible(Ljava/lang/String;)I", "/data/app/com.github.unidbg.noresources-1/lib/arm64"));
        assertEquals(0b011, (int) app.callStatic(GUEST, "defaults()I"));
        ArtException e = assertThrows(ArtException.class, () -> app.loadLibrary("missing"));
        assertEquals("java.lang.UnsatisfiedLinkError", e.getThrowable().getType().getName());
    }

    @Test
    public void objects() {
        ArtClass type = app.findClass(GUEST);
        ArtObject object = type.newObject("(Ljava/lang/String;)V", "text \uD83D\uDE00");
        assertEquals("text \uD83D\uDE007ab5", object.call("join(I[Ljava/lang/String;)Ljava/lang/String;", 7, new String[]{"a", "b"}));
        object.setField("text:Ljava/lang/String;", "");
        object.setField("number:J", Long.MAX_VALUE);
        assertEquals("-1" + Long.MAX_VALUE, object.call("join(I[Ljava/lang/String;)Ljava/lang/String;", -1, new String[0]));
        assertEquals("", object.getField("text:Ljava/lang/String;"));
        assertEquals(type, object.getType());
    }

    @Test
    public void arrays() {
        int[] numbers = {3, 1, 2};
        assertArrayEquals(new int[]{1, 2, 3}, (int[]) app.callStatic(GUEST, "sort([I)[I", (Object) numbers));
        assertArrayEquals(new int[]{1, 2, 3}, numbers);
    }

    @Test
    public void exceptions() {
        ArtException e = assertThrows(ArtException.class, () -> app.callStatic(GUEST, "fail(Ljava/lang/String;)V", "message"));
        assertEquals("message", e.getThrowable().call("getMessage()Ljava/lang/String;"));
        assertTrue(e.getMessage(), e.getMessage().contains("java.lang.IllegalStateException: message\n\tat com.example.Guest.fail(Guest.java:"));
        assertTrue(e.getMessage(), e.getMessage().contains("Caused by: java.lang.RuntimeException: cause"));
        assertThrows(ArtException.class, () -> app.findClass("com/example/Missing"));
        assertEquals(-1, (int) app.callStatic(GUEST, "length(Ljava/lang/String;)I", (Object) null));
    }

    @Test
    public void threads() {
        assertEquals("text in second", app.callStatic(GUEST, "inThread(Ljava/lang/String;)Ljava/lang/String;", "text"));
    }

    @Test
    public void replacedMethod() {
        ArtClass type = app.findClass(GUEST);
        ArtObject object = type.newObject("(Ljava/lang/String;)V", "text");
        String mix = "mix(ZBCSIJLjava/lang/String;[IFDFFFFFFDC)D";
        assertEquals("11.25 [1, 2]", object.call("callMix()Ljava/lang/String;"));
        type.replace(mix, call -> {
            assertEquals("text", call.getTarget().getField("text:Ljava/lang/String;"));
            int[] numbers = call.getArg(7);
            assertArrayEquals(new int[]{1, 2}, numbers);
            Object[] args = call.getArgs();
            assertArrayEquals(new Object[]{true, (byte) -2, '\u1234', (short) -4, -5, Long.MIN_VALUE + 6, "seven", numbers, 1.5f, -2.5, 3f, 4f, 5f, 6f, 7f, 8f, 9.25, 'z'}, args);
            args[16] = 0.5;
            double result = call.callOriginal(args);
            numbers[0] = 3;
            return result * 2;
        });
        assertEquals("5.0 [3, 2]", object.call("callMix()Ljava/lang/String;"));
        assertThrows(IllegalArgumentException.class, () -> app.replace("java/lang/Runnable", "run()V", call -> null));
        assertThrows(ArtException.class, () -> type.replace("missing()V", call -> null));
    }

    @Test
    public void replacedConstructor() {
        ArtClass type = app.findClass(GUEST);
        String constructor = "(Ljava/lang/String;)V";
        type.replace("<init>" + constructor, call -> call.callOriginal("first " + call.getArg(0)));
        type.replace("<init>" + constructor, call -> call.callOriginal("second " + call.getArg(0))); // which runs what is there: the first
        assertEquals("first second text", type.newObject(constructor, "text").getField("text:Ljava/lang/String;"));
    }

    @Test
    public void replacedNativeMethod() {
        int[] calls = new int[1];
        app.replace(GUEST, "answer()I", call -> {
            assertEquals(app.findClass(GUEST), call.getTarget());
            calls[0]++;
            return call.callOriginal();
        });
        assertEquals(42, (int) app.callStatic(GUEST, "answer()I"));
        assertEquals(1, calls[0]);
    }

    @Test
    public void replacedMethodThrows() {
        ArtClass type = app.findClass(GUEST);
        IllegalArgumentException thrown = new IllegalArgumentException("of the host");
        type.replace("check(Ljava/lang/String;)Ljava/lang/String;", call -> {
            switch ((String) call.getArg(0)) {
                case "host":
                    throw thrown;
                case "guest":
                    return app.callStatic(GUEST, "fail(Ljava/lang/String;)V", "of the guest");
                case "type":
                    return 1;
                case "thread":
                    app.callStatic("java/lang/System", "gc()V");
                    ArtObject thread = app.callStatic("java/lang/Thread", "currentThread()Ljava/lang/Thread;");
                    return thread.call("getName()Ljava/lang/String;") + " " + call.callOriginal(call.getArgs());
                default:
                    return null;
            }
        });
        String callCheck = "callCheck(Ljava/lang/String;)Ljava/lang/String;", check = "check(Ljava/lang/String;)Ljava/lang/String;";
        assertEquals("caught java.lang.IllegalArgumentException: of the host", type.callStatic(callCheck, "host"));
        assertEquals("caught of the guest", type.callStatic(callCheck, "guest"));
        assertNull(type.callStatic(callCheck, "nothing"));
        ArtException e = assertThrows(ArtException.class, () -> type.callStatic(check, "host"));
        assertSame(thrown, e.getCause());
        e = assertThrows(ArtException.class, () -> type.callStatic(check, "guest"));
        assertNull(e.getCause());
        e = assertThrows(ArtException.class, () -> type.callStatic(check, "type"));
        assertEquals("The result has to be a java.lang.String: 1", e.getCause().getMessage());
        assertEquals("checker checked thread", type.callStatic("checkInThread(Ljava/lang/String;)Ljava/lang/String;", "thread"));
    }

    @Test
    public void replacedMethodOfTheSystem() {
        app.replace("android/provider/Settings$Secure", "getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;",
                call -> call.getArg(1).equals("android_id") ? "0123456789abcdef" : null);
        assertEquals("0123456789abcdef", app.callStatic("android/provider/Settings$Secure", "getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;", null, "android_id"));
    }

    @Test
    public void main() {
        assertEquals(0, app.run(GUEST, "a", "b", "c"));
        assertEquals(3, (int) app.findClass(GUEST).getStaticField("count:I"));
    }

    @Test
    public void system() {
        assertEquals(36, (int) app.findClass("android/os/Build$VERSION").getStaticField("SDK_INT:I"));
        assertEquals("aGVsbG8=", app.callStatic("android/util/Base64", "encodeToString([BI)Ljava/lang/String;", new byte[]{'h', 'e', 'l', 'l', 'o'}, 2));
        ArtObject json = app.findClass("org/json/JSONObject").newObject("(Ljava/lang/String;)V", "{\"a\": [1, null]}");
        assertEquals("{\"a\":[1,null]}", json.call("toString()Ljava/lang/String;"));
    }

}
