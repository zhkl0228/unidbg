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
import static org.junit.Assume.assumeNotNull;

/**
 * The app of {@link ArtAppTest} with a module for the API of LSPosed, whose code is in src/test/native/lsposed.
 */
public class LsposedModuleTest {

    private static final String SYSTEM = System.getProperty("test.system");
    private static final String GUEST = "com/example/Guest";
    private static final File MODULE = new File("src/test/resources/lsposed.apk");

    @Rule
    public final TemporaryFolder rootDir = new TemporaryFolder();

    private ArtApp app;

    @Before
    public void open() {
        assumeNotNull(SYSTEM);
        app = ArtApp.builder(new File("src/test/resources/guest.apk")).setSystem(new File(SYSTEM)).setRootDir(rootDir.getRoot()).addBackendFactory(new DynarmicFactory(true)).open();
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

    /** The module sees the component factory of the app before it exists, and the class loader that it makes. */
    @Test
    public void start() {
        app.loadXposedModule(MODULE);
        assertEquals("loaded com.example.guest false unidbg 102\ndetached com.example.guest\npackage com.example.guest true\nfactory\n" +
                "ready com.example.guest com.example.Factory com.example.Factory$Loader true", check("module log"));
        ArtObject application = app.getApplication();
        application.call("onCreate()V");
        assertEquals("new, attached, created", application.getField("state:Ljava/lang/String;"));
        assertEquals("onCreate com.example.App []", check("module log"));

        ArtObject resolver = app.getContext().call("getContentResolver()Landroid/content/ContentResolver;");
        assertEquals("from the module", app.callStatic("android/provider/Settings$Secure", "getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;", resolver, "android_id"));
        assertEquals("com.example.lsposed /data/app/com.example.lsposed-1/base.apk 1", check("module info"));
    }

    @Test
    public void hooks() {
        app.loadXposedModule(MODULE);
        assertEquals("checked plain", check("plain"));
        assertEquals("checked changed", check("change"));
        assertEquals("checked twice checked again", check("twice"));
        assertEquals("caught from the hook", check("throw"));
        assertEquals("checked fail", check("fail")); // What the hook itself throws is in the log only
        assertEquals("checked fail late", check("fail late"));

        app.callStatic(GUEST, "fail(Ljava/lang/String;)V", "known");
        ArtException e = assertThrows(ArtException.class, () -> app.callStatic(GUEST, "fail(Ljava/lang/String;)V", "unknown"));
        assertEquals("unknown", e.getThrowable().call("getMessage()Ljava/lang/String;"));

        check("module log");
        ArtObject object = app.findClass(GUEST).newObject("(Ljava/lang/String;)V", "text");
        assertEquals("13.0 [1, 2]", object.call("callMix()Ljava/lang/String;"));
        assertEquals("text!7ab6", object.call("join(I[Ljava/lang/String;)Ljava/lang/String;", 7, new String[]{"a", "b"}));
        assertEquals("constructor null\nmix [true, -2, ሴ, -4, -5, -9223372036854775802, seven, [1, 2], 1.5, -2.5, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.25, z]", check("module log"));

        assertEquals("IllegalArgumentException: Has no code to hook: public abstract void java.lang.Runnable.run()\n" +
                "IllegalArgumentException: Runs the hooks itself: public native java.lang.Object java.lang.reflect.Method.invoke(java.lang.Object,java.lang.Object[]) throws java.lang.IllegalAccessException,java.lang.IllegalArgumentException,java.lang.reflect.InvocationTargetException\n" +
                "ClassNotFoundException: de.robv.android.xposed.XposedBridge\nfalse", check("module refused"));
    }

    /** By priority, and those of a module for the older API inside. */
    @Test
    public void order() {
        app.loadXposedModule(new File("src/test/resources/module.apk"));
        app.loadXposedModule(MODULE);
        String other = check("module log"); // The hook of the newer API comes first
        assertEquals("loaded com.example.guest false unidbg 102", other.substring(0, other.indexOf('\n')));
        assertEquals(2 * 31 + 4 + 1 + 1, (int) app.callStatic(GUEST, "add(II)I", 2, 4));
        assertEquals("before early [2, 4]\nbefore late [2, 4]\nafter late 67\nafter early 68", check("module log"));
        assertEquals("sum 69 sum -67 IllegalStateException: The method does not have this hook any more: static int com.example.Guest.add(int,int) 67 add", check("module id"));
    }

    @Test
    public void invokers() {
        app.loadXposedModule(MODULE);
        assertEquals("named a1, renamed never2, named never3\n([named a1]), <renamed never2>, ([named never3])\n[named a1], renamed never2, [named never3]\n" +
                "named a1, renamed never2, named never3\na+ b+ Renamed c\nthrown known\nreturned null", check("module invoke"));
    }

    @Test
    public void deoptimize() {
        app.loadXposedModule(MODULE);
        assertEquals("3026 2026 true 3026", check("module deoptimize"));
    }

    /** Runs once, and not when the module looks for it. */
    @Test
    public void initializer() {
        app.loadXposedModule(MODULE);
        assertEquals("false IllegalArgumentException: Has no static initializer: class com.example.lsposed.Named", check("module initializer"));
        check("module log");
        assertEquals(8, (int) app.callStatic("com/example/Guest$Initialized", "getNumber()I"));
        assertEquals("initializer static void com.example.Guest$Initialized.<clinit>() null []", check("module log"));
        assertEquals(8, (int) app.callStatic("com/example/Guest$Initialized", "getNumber()I"));
        assertEquals("", check("module log"));
    }

    /**
     * The library of the module hooks one of the app before the app calls it, and tells of each library that is opened. The code of a
     * function is the old one once it has no hook.
     */
    @Test
    public void nativeHooks() {
        app.loadXposedModule(MODULE);
        assertEquals("2 init libhooks.so JNI_OnLoad libguest.so hooked", check("module native events"));
        assertEquals(1042, (int) app.callStatic(GUEST, "answer()I"));
        assertEquals("0 -1 as before", check("module native unhook"));
        assertEquals(42, (int) app.callStatic(GUEST, "answer()I"));
        assertEquals("0 -1 same", check("module native hook"));
        assertEquals(84, (int) app.callStatic(GUEST, "answer()I"));
        assertEquals("0 1 0 1", check("module native getppid"));
        assertEquals("libc.so null", check("module native open"));
    }

    /** What the app of the module gives it. */
    @Test
    public void files() throws IOException {
        app.loadXposedModule(MODULE);
        assertEquals("none", check("module no files"));
        File directory = new File(rootDir.getRoot(), "data/adb/xposed/com.example.lsposed");
        String preferences = "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n<map>\n    <string name=\"name\">of the module</string>\n    <int name=\"number\" value=\"5\" />\n</map>\n";
        FileUtils.write(new File(directory, "shared_prefs/settings.xml"), preferences, StandardCharsets.UTF_8);
        FileUtils.write(new File(directory, "files/a.txt"), "a line", StandardCharsets.UTF_8);
        assertEquals("of the module 5 {}", check("module preferences"));
        assertEquals("[a.txt] a line", check("module files"));
    }

}
