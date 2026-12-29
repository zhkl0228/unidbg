package com.github.unidbg.art;

import com.github.unidbg.arm.backend.DynarmicFactory;
import org.apache.commons.io.FileUtils;
import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeNotNull;

/**
 * The app of {@link ArtAppTest} with a module whose code is in src/test/native/module.
 */
public class XposedModuleTest {

    private static final String SYSTEM = System.getProperty("test.system");
    private static final String GUEST = "com/example/Guest";
    private static final File APP = new File("src/test/resources/guest.apk");

    @Rule
    public final TemporaryFolder rootDir = new TemporaryFolder();

    private ArtApp app;

    @Before
    public void open() throws IOException {
        assumeNotNull(SYSTEM);
        String preferences = "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n    <string name=\"name\">of the module</string>\n    <int name=\"number\" value=\"5\" />\n</map>\n";
        FileUtils.write(new File(rootDir.getRoot(), "data/data/com.example.module/shared_prefs/settings.xml"), preferences, StandardCharsets.UTF_8);
        app = ArtApp.builder(APP).setSystem(new File(SYSTEM)).setRootDir(rootDir.getRoot()).addBackendFactory(new DynarmicFactory(true)).open();
        app.loadXposedModule(new File("src/test/resources/module.apk"));
    }

    @After
    public void close() {
        if (app != null) {
            app.close();
        }
    }

    /**
     * @param text begins with "module" for what is to be answered by that
     */
    private String check(String text) {
        return app.callStatic(GUEST, "callCheck(Ljava/lang/String;)Ljava/lang/String;", text);
    }

    /** It is loaded before the application is made, and sees that too: compiled code of the system has the method in another one. */
    @Test
    public void start() {
        String loaded = "zygote /data/app/com.example.module-1/base.apk false 90\npackage com.example.guest com.example.guest com.example.guest true\nother com.example.guest";
        assertEquals(loaded, check("module log"));
        ArtObject application = app.getApplication();
        application.call("onCreate()V");
        assertEquals("new, attached, created", application.getField("state:Ljava/lang/String;"));
        assertEquals("attach com.example.App new\nonCreate true 0", check("module log"));
    }

    @Test
    public void hooks() {
        assertEquals("checked plain", check("plain"));
        assertEquals("checked changed", check("change"));
        assertEquals("caught from the hook", check("throw"));
        assertEquals("checked fail", check("fail")); // An exception of the hook itself is in the log only
        assertEquals("add 65", check("module unhook") + " " + app.callStatic(GUEST, "add(II)I", 2, 3));

        app.callStatic(GUEST, "fail(Ljava/lang/String;)V", "known");
        ArtException e = assertThrows(ArtException.class, () -> app.callStatic(GUEST, "fail(Ljava/lang/String;)V", "unknown"));
        assertEquals("unknown", e.getThrowable().call("getMessage()Ljava/lang/String;"));
        assertEquals("Cannot hook interfaces: public abstract void java.lang.Runnable.run()", check("module abstract"));
        assertEquals("com.example.Guest#missing()#exact", check("module missing"));
    }

    @Test
    public void arguments() {
        check("module log");
        ArtObject object = app.findClass(GUEST).newObject("(Ljava/lang/String;)V", "text");
        assertEquals("13.0 [100, 2]", object.call("callMix()Ljava/lang/String;"));
        assertEquals("mix BBCSILSiFDFFFFFFDC [true, -2, ሴ, -4, -5, -9223372036854775802, seven, [1, 2], 1.5, -2.5, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.25, z]", check("module log"));
        assertEquals("text!7ab6 text!", object.call("join(I[Ljava/lang/String;)Ljava/lang/String;", 7, new String[]{"a", "b"}));
        assertEquals("new!3-6 new! back 8 9", check("module helpers"));
    }

    /** By priority, around a replaced method that calls the original one. */
    @Test
    public void order() {
        check("module log");
        assertEquals(66 + 1, (int) app.callStatic(GUEST, "add(II)I", 2, 4));
        assertEquals("before early [2, 4]\nafter early 67", check("module log"));
    }

    /** Those of JNI, of another thread, of compiled code, and while the garbage collector moves the class. */
    @Test
    public void callers() throws Exception {
        check("module log");
        assertEquals("back 4, sum 3", app.callStatic(GUEST, "describe(Ljava/lang/String;[I)Ljava/lang/String;", "text", new int[]{1, 2}));
        assertEquals("before back [4]\nafter back back 4", check("module log"));
        assertEquals("checked changed", app.callStatic(GUEST, "checkInThread(Ljava/lang/String;)Ljava/lang/String;", "change"));

        String collected = app.callStatic("com/example/Guest$Late", "collect(Ljava/lang/String;)Ljava/lang/String;", "text");
        assertTrue(collected, collected.startsWith("String text com.example.Guest$Late.collect(Guest.java:"));
        assertEquals("before collect [text]\nafter collect " + collected, check("module log"));

        check("module unhook");
        int plain = app.callStatic(GUEST, "hash(I)I", 3);
        for (int i = 0; i < 20; i++) {
            app.callStatic(GUEST, "hash(I)I", 1000); // so it is compiled
        }
        assertEquals("hooked", check("module hash"));
        assertEquals(plain * 2, (int) app.callStatic(GUEST, "hash(I)I", 3));
    }

    @Test
    public void system() {
        ArtObject resolver = app.getContext().call("getContentResolver()Landroid/content/ContentResolver;");
        assertEquals("from the module", app.callStatic("android/provider/Settings$Secure", "getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;", resolver, "android_id"));
    }

    /** Its resources, its library and its preferences. */
    @Test
    public void files() {
        assertEquals("a module", check("module resources"));
        assertEquals("43", check("module library"));
        assertEquals("of the module 5", check("module preferences"));
        assertThrows(UnsupportedOperationException.class, () -> app.loadXposedModule(APP));
    }

}
