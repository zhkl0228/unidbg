package com.github.unidbg.art;

import com.github.unidbg.arm.backend.DynarmicFactory;
import org.junit.AfterClass;
import org.junit.BeforeClass;
import org.junit.ClassRule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assume.assumeNotNull;

/**
 * What the app of {@link ArtAppTest} has from its Context.
 */
public class ContextTest {

    private static final String SYSTEM = System.getProperty("test.system");
    private static final String PACKAGE = "com.example.guest";
    private static final String ANDROID_ID = "0123456789abcdef";

    private static ArtApp app;
    private static ArtObject context;

    @BeforeClass
    public static void open() throws IOException {
        assumeNotNull(SYSTEM);
        app = openApp();
        app.setSetting("secure", "android_id", ANDROID_ID);
        context = app.getContext();
    }

    @ClassRule
    public static final TemporaryFolder FOLDER = new TemporaryFolder(); // the app starts without the files of an earlier run

    private static ArtApp openApp() throws IOException {
        return ArtApp.builder(new File("src/test/resources/guest.apk")).setSystem(new File(SYSTEM)).setRootDir(FOLDER.newFolder()).addBackendFactory(new DynarmicFactory(true)).open();
    }

    @AfterClass
    public static void close() {
        if (app != null) {
            app.close();
        }
    }

    private static String getPath(ArtObject file) {
        return file.call("getPath()Ljava/lang/String;");
    }

    @Test
    public void directories() {
        assertEquals(PACKAGE, context.call("getPackageName()Ljava/lang/String;"));
        assertEquals("/data/app/" + PACKAGE + "-1/base.apk", context.call("getPackageCodePath()Ljava/lang/String;"));
        ArtObject files = context.call("getFilesDir()Ljava/io/File;");
        assertEquals("/data/user/0/" + PACKAGE + "/files", getPath(files));
        assertTrue(files.call("isDirectory()Z"));
        assertEquals("/storage/emulated/0/Android/data/" + PACKAGE + "/cache", getPath(context.call("getExternalCacheDir()Ljava/io/File;")));
    }

    /** The parser of packages asks for them, which reads them then. */
    @Test
    public void featureFlags() {
        ArtObject flags = app.callStatic("com/android/internal/pm/pkg/parsing/ParsingPackageUtils", "getAconfigFlags()Lcom/android/internal/pm/pkg/component/AconfigFlags;");
        assertEquals(true, flags.call("getFlagValue(Ljava/lang/String;)Ljava/lang/Boolean;", "android.content.res.manifest_flagging"));
        assertNull(flags.call("getFlagValue(Ljava/lang/String;)Ljava/lang/Boolean;", "android.content.res.missing"));
    }

    @Test
    public void preferences() {
        ArtObject preferences = context.call("getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;", "test", 0);
        ArtObject editor = preferences.call("edit()Landroid/content/SharedPreferences$Editor;");
        editor.call("putInt(Ljava/lang/String;I)Landroid/content/SharedPreferences$Editor;", "number", 5);
        assertTrue(editor.call("commit()Z"));
        assertEquals(5, (int) preferences.call("getInt(Ljava/lang/String;I)I", "number", 0));
        ArtObject file = app.findClass("java/io/File").newObject("(Ljava/lang/String;)V", "/data/user/0/" + PACKAGE + "/shared_prefs/test.xml");
        assertTrue(file.call("isFile()Z"));
    }

    @Test
    public void resources() {
        ArtObject resources = context.call("getResources()Landroid/content/res/Resources;");
        int label = resources.call("getIdentifier(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)I", "label", "string", PACKAGE);
        assertEquals("Guest", context.call("getString(I)Ljava/lang/String;", label));
        ArtObject configuration = app.findClass("android/content/res/Configuration").newObject("(Landroid/content/res/Configuration;)V",
                resources.<ArtObject>call("getConfiguration()Landroid/content/res/Configuration;"));
        ArtObject locale = app.callStatic("java/util/Locale", "forLanguageTag(Ljava/lang/String;)Ljava/util/Locale;", "de-DE");
        configuration.call("setLocale(Ljava/util/Locale;)V", locale);
        ArtObject german = context.call("createConfigurationContext(Landroid/content/res/Configuration;)Landroid/content/Context;", configuration);
        assertEquals("Gast", german.call("getString(I)Ljava/lang/String;", label));

        ArtObject asset = context.<ArtObject>call("getAssets()Landroid/content/res/AssetManager;").call("open(Ljava/lang/String;)Ljava/io/InputStream;", "text.txt");
        assertEquals("an asset", new String(asset.call("readAllBytes()[B"), StandardCharsets.UTF_8));
        ArtObject metrics = resources.call("getDisplayMetrics()Landroid/util/DisplayMetrics;");
        assertEquals(1080, (int) metrics.getField("widthPixels:I"));
    }

    private static boolean isInitialized(ArtObject type) {
        return type.<Integer>getField("status:I") >>> 28 >= 14; // ClassStatus::kInitialized of ART
    }

    /**
     * They are there for native code that measures text, before anything has used the class for them.
     */
    @Test
    public void fonts() throws Exception {
        try (ArtApp other = openApp()) {
            other.getContext();
            ArtObject type = other.callStatic("java/lang/Class", "forName(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;", "android.graphics.Typeface", false, null);
            assertFalse("The start has loaded the fonts", isInitialized(type));
            ArtObject paint = other.findClass("android/graphics/Paint").newObject("()V");
            float width = paint.call("measureText(Ljava/lang/String;)F", "text");
            assertTrue(String.valueOf(width), width > 0);
            assertTrue(isInitialized(type));

            ArtClass typeface = other.findClass("android/graphics/Typeface");
            ArtObject usual = typeface.getStaticField("DEFAULT:Landroid/graphics/Typeface;");
            ArtObject monospace = typeface.callStatic("create(Ljava/lang/String;I)Landroid/graphics/Typeface;", "monospace", 0);
            assertFalse(usual.call("equals(Ljava/lang/Object;)Z", monospace));
            paint.call("setTypeface(Landroid/graphics/Typeface;)Landroid/graphics/Typeface;", monospace);
            assertNotEquals(width, paint.call("measureText(Ljava/lang/String;)F", "text"), 0.1f);
        }
    }

    @Test
    public void packageManager() throws Exception {
        ArtObject manager = context.call("getPackageManager()Landroid/content/pm/PackageManager;");
        String getPackageInfo = "getPackageInfo(Ljava/lang/String;I)Landroid/content/pm/PackageInfo;";
        ArtObject info = manager.call(getPackageInfo, PACKAGE, 0x40); // GET_SIGNATURES
        assertEquals("1.2", info.getField("versionName:Ljava/lang/String;"));
        assertEquals(7L, (long) info.call("getLongVersionCode()J"));
        Object[] signatures = info.getField("signatures:[Landroid/content/pm/Signature;");
        byte[] certificate = ((ArtObject) signatures[0]).call("toByteArray()[B");
        X509Certificate parsed = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(certificate));
        assertEquals("CN=unidbg", parsed.getSubjectX500Principal().getName());
        ArtException e = assertThrows(ArtException.class, () -> manager.call(getPackageInfo, "com.example.other", 0));
        assertEquals("android.content.pm.PackageManager$NameNotFoundException", e.getThrowable().getType().getName());

        String name = "(Ljava/lang/String;Ljava/lang/String;)V";
        ArtObject service = app.findClass("android/content/ComponentName").newObject(name, PACKAGE, "com.example.Service");
        ArtObject serviceInfo = manager.call("getServiceInfo(Landroid/content/ComponentName;I)Landroid/content/pm/ServiceInfo;", service, 0x80); // GET_META_DATA
        assertEquals("of the service", serviceInfo.<ArtObject>getField("metaData:Landroid/os/Bundle;").call("getString(Ljava/lang/String;)Ljava/lang/String;", "key"));
        ArtObject disabled = app.findClass("android/content/ComponentName").newObject(name, PACKAGE, "com.example.Provider$Disabled");
        String getProviderInfo = "getProviderInfo(Landroid/content/ComponentName;I)Landroid/content/pm/ProviderInfo;";
        assertThrows(ArtException.class, () -> manager.call(getProviderInfo, disabled, 0));
        assertFalse(manager.<ArtObject>call(getProviderInfo, disabled, 0x200).getField("enabled:Z")); // MATCH_DISABLED_COMPONENTS

        assertEquals(0, (int) context.call("checkSelfPermission(Ljava/lang/String;)I", "android.permission.INTERNET"));
        assertEquals(-1, (int) context.call("checkSelfPermission(Ljava/lang/String;)I", "android.permission.CAMERA"));
        assertTrue(manager.call("hasSystemFeature(Ljava/lang/String;)Z", "android.hardware.wifi"));
        assertFalse(manager.call("hasSystemFeature(Ljava/lang/String;)Z", "android.hardware.type.watch"));
    }

    @Test
    public void settings() {
        ArtObject resolver = context.call("getContentResolver()Landroid/content/ContentResolver;");
        assertEquals(ANDROID_ID, app.callStatic("android/provider/Settings$Secure", "getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;", resolver, "android_id"));
        assertNull(app.callStatic("android/provider/Settings$Global", "getString(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;", resolver, "http_proxy"));
        assertEquals(3, (int) app.callStatic("android/provider/Settings$Global", "getInt(Landroid/content/ContentResolver;Ljava/lang/String;I)I", resolver, "adb_enabled", 3));
    }

    @Test
    public void answers() {
        ArtObject telephony = context.call("getSystemService(Ljava/lang/String;)Ljava/lang/Object;", "phone");
        String method = "getNetworkCountryIsoForPhone(I)Ljava/lang/String;";
        ArtException e = assertThrows(ArtException.class, () -> telephony.call("getNetworkCountryIso()Ljava/lang/String;"));
        assertEquals("com.android.internal.telephony.ITelephony->" + method, e.getCause().getMessage());
        app.answer("com/android/internal/telephony/ITelephony", method, call -> {
            assertEquals(Integer.MAX_VALUE, (int) call.<Integer>getArg(0)); // the default phone, as there is no SIM card
            return "de";
        });
        assertEquals("de", telephony.call("getNetworkCountryIso()Ljava/lang/String;"));
    }

    @Test
    public void application() {
        ArtObject application = app.getApplication();
        assertEquals("com.example.App", application.getType().getName());
        assertEquals(app.findClass("com/example/App"), application.getType());
        assertEquals("new, attached", application.getField("state:Ljava/lang/String;"));
        application.call("onCreate()V");
        ArtObject same = application.call("getApplicationContext()Landroid/content/Context;");
        assertEquals("new, attached, created", same.getField("state:Ljava/lang/String;"));
        assertEquals("new, attached, created", app.getContext().getField("state:Ljava/lang/String;"));
    }

    private static int delete(ArtApp app, String authority) {
        ArtObject resolver = app.getContext().call("getContentResolver()Landroid/content/ContentResolver;");
        ArtObject uri = app.callStatic("android/net/Uri", "parse(Ljava/lang/String;)Landroid/net/Uri;", "content://" + authority);
        return resolver.call("delete(Landroid/net/Uri;Ljava/lang/String;[Ljava/lang/String;)I", uri, null, null);
    }

    @Test
    public void providers() throws Exception {
        try (ArtApp other = openApp()) {
            ArtObject application = other.getApplication();
            String state = "state:Ljava/lang/String;";
            ArtClass second = other.findClass("com/example/Provider$Second");
            second.setStaticField("fails:Z", true);
            ArtException e = assertThrows(ArtException.class, other::startProviders);
            assertTrue(e.getMessage(), e.getMessage().contains("Unable to get provider com.example.Provider$Second: java.lang.IllegalStateException: as the test wants"));
            assertEquals("new, attached, First", application.getField(state));
            assertEquals("First".length(), delete(other, PACKAGE + ".other"));

            second.setStaticField("fails:Z", false);
            assertEquals("Second".length(), delete(other, PACKAGE + ".second")); // which starts it
            other.startProviders();
            other.startProviders("com/example/Provider$First");
            assertEquals("new, attached, First, Second", application.getField(state));

            assertThrows(IllegalArgumentException.class, () -> other.startProviders("com/example/Provider$Disabled"));
            e = assertThrows(ArtException.class, () -> delete(other, PACKAGE + ".remote"));
            assertTrue(e.getMessage(), e.getMessage().contains("The content provider com.example.Provider$Remote runs in another process of the app: " + PACKAGE + ":remote"));
            e = assertThrows(ArtException.class, () -> delete(other, PACKAGE + ".missing"));
            assertEquals("Unknown URL content://" + PACKAGE + ".missing", e.getThrowable().call("getMessage()Ljava/lang/String;"));
        }
    }

    @Test
    public void implementedInterface() {
        ArtObject preferences = context.call("getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;", "listened", 0);
        String[] changed = new String[1];
        ArtObject listener = app.implement("android/content/SharedPreferences$OnSharedPreferenceChangeListener", call -> {
            assertEquals("onSharedPreferenceChanged(Landroid/content/SharedPreferences;Ljava/lang/String;)V", call.getMethod());
            ArtObject changedPreferences = call.getArg(0);
            changed[0] = call.getArg(1) + changedPreferences.<String>call("getString(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;", call.getArg(1), null);
            assertThrows(UnsupportedOperationException.class, call::callOriginal);
            return null;
        });
        preferences.call("registerOnSharedPreferenceChangeListener(Landroid/content/SharedPreferences$OnSharedPreferenceChangeListener;)V", listener);
        preferences.<ArtObject>call("edit()Landroid/content/SharedPreferences$Editor;")
                .<ArtObject>call("putString(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;", "key", "value").call("apply()V");
        assertEquals("keyvalue", changed[0]);

        ArtObject backwards = app.implement("java/util/Comparator", call -> call.<String>getArg(1).compareTo(call.getArg(0)));
        String[] words = {"a", "c", "b"};
        ArtObject list = app.callStatic("java/util/Arrays", "asList([Ljava/lang/Object;)Ljava/util/List;", (Object) words);
        app.callStatic("java/util/Collections", "sort(Ljava/util/List;Ljava/util/Comparator;)V", list, backwards);
        assertEquals("[c, b, a]", list.call("toString()Ljava/lang/String;"));
    }

    @Test
    public void messages() {
        ArtObject handler = app.findClass("android/os/Handler").newObject("(Landroid/os/Looper;)V", app.<ArtObject>callStatic("android/os/Looper", "getMainLooper()Landroid/os/Looper;"));
        String post = "post(Ljava/lang/Runnable;)Z", runnable = "java/lang/Runnable";
        StringBuilder order = new StringBuilder();
        handler.call("postDelayed(Ljava/lang/Runnable;J)Z", app.implement(runnable, _call -> order.append("late ")), 200);
        handler.call(post, app.implement(runnable, _call -> {
            handler.call(post, app.implement(runnable, _next -> order.append("next ")));
            return order.append("first ");
        }));
        assertEquals("", order.toString());
        app.runMessages(0, TimeUnit.MILLISECONDS);
        assertEquals("first ", order.toString()); // the next one was posted after the call
        app.runMessages(400, TimeUnit.MILLISECONDS);
        assertEquals("first next late ", order.toString());

        app.callStatic("android/os/AsyncTask", "execute(Ljava/lang/Runnable;)V", app.implement(runnable, _call -> {
            handler.call(post, app.implement(runnable, _next -> order.append("from a thread")));
            return null;
        }));
        app.runMessages(100, TimeUnit.MILLISECONDS);
        assertEquals("first next late from a thread", order.toString());

        IllegalStateException thrown = new IllegalStateException("in a message");
        handler.call(post, app.implement(runnable, _call -> {
            throw thrown;
        }));
        handler.call(post, app.implement(runnable, _call -> order.append(", after")));
        assertEquals(thrown, assertThrows(ArtException.class, () -> app.runMessages(0, TimeUnit.MILLISECONDS)).getCause());
        app.runMessages(0, TimeUnit.MILLISECONDS);
        assertEquals("first next late from a thread, after", order.toString());
    }

    @Test
    public void endedRuntime() throws Exception {
        try (ArtApp other = openApp()) {
            ArtClass sensors = other.findClass("android/hardware/SystemSensorManager"); // whose native code asks a service itself
            IllegalStateException e = assertThrows(IllegalStateException.class, () -> sensors.callStatic("nativeCreate(Ljava/lang/String;)J", PACKAGE));
            assertTrue(e.getMessage(), e.getCause().getMessage().contains("sensorservice"));
            IllegalStateException next = assertThrows(IllegalStateException.class, () -> other.findClass("java/lang/Integer"));
            assertEquals(e, next.getCause());
        }
    }

}
