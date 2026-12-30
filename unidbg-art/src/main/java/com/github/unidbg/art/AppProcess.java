package com.github.unidbg.art;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.linux.android.dvm.InstalledApp;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * What android.app.ActivityThread has of an app, which starts here as on a device: only that this has the part of the activity manager,
 * and that {@link #runMessages} has the part of the loop that waits for messages.
 */
final class AppProcess {

    private final AndroidEmulator emulator;
    private final ArtRuntime runtime;
    private final PackageServices packages;
    private final ArtObject thread;
    private final ArtObject loadedApk;
    private final ArtObject mainLooper;
    private final ArtObject handler; // of the main thread
    private final ArtObject end; // comes after the messages that are to run
    private boolean endReached;

    AppProcess(AndroidEmulator emulator, ArtRuntime runtime, SystemServices services, SystemConfiguration configuration, InstalledPackage app) {
        this.emulator = emulator;
        this.runtime = runtime;
        this.packages = new PackageServices(runtime, services, configuration, app);
        new DefaultServices(runtime, services, packages, this::startProvider);

        // As main() of ActivityThread
        ArtClass activityThread = runtime.findClass("android/app/ActivityThread");
        activityThread.callStatic("initializeMainlineModules()V");
        runtime.findClass("android/os/Looper").callStatic("prepareMainLooper()V");
        this.thread = activityThread.newObject("()V");
        thread.call("attach(ZJ)V", false, 0);

        deferFonts();
        deferFeatureFlags();

        // What the activity manager sends then
        ArtObject data = runtime.findClass("android/app/ActivityThread$AppBindData").newObject("()V");
        data.setField("processName:Ljava/lang/String;", app.name);
        ArtObject info = PackageServices.getApplicationInfo(packages.getPackageInfo(app, 0));
        String componentFactory = info.getField(COMPONENT_FACTORY);
        info.setField(COMPONENT_FACTORY, null); // startCode() has it
        data.setField("appInfo:Landroid/content/pm/ApplicationInfo;", info);
        data.setField("restrictedBackupMode:Z", true); // without the code of the app
        data.setField("config:Landroid/content/res/Configuration;", getConfiguration());
        data.setField("compatInfo:Landroid/content/res/CompatibilityInfo;",
                runtime.findClass("android/content/res/CompatibilityInfo").getStaticField("DEFAULT_COMPATIBILITY_INFO:Landroid/content/res/CompatibilityInfo;"));
        data.setField("disabledCompatChanges:[J", new long[0]);
        data.setField("mLoggableCompatChanges:[J", new long[0]);
        thread.setField("mCoreSettings:Landroid/os/Bundle;", runtime.findClass("android/os/Bundle").newObject("()V"));
        thread.call("handleBindApplication(Landroid/app/ActivityThread$AppBindData;)V", data);
        this.loadedApk = data.getField("info:Landroid/app/LoadedApk;");
        getApplicationInfo().setField(COMPONENT_FACTORY, componentFactory);

        this.mainLooper = runtime.findClass("android/os/Looper").callStatic("getMainLooper()Landroid/os/Looper;");
        this.handler = runtime.findClass("android/os/Handler").newObject("(Landroid/os/Looper;)V", mainLooper);
        this.end = runtime.getHostObjects().create(runtime.findClass("java/lang/Runnable"), _call -> {
            endReached = true;
            return null;
        });
    }

    private boolean fontsLoaded;

    /**
     * The fonts of the system take half a second and 87 MB, which the processes of a device share. Here they are loaded when something
     * uses their class for the first time: by its initializer, as Android has it for a start without a process that has them already.
     */
    private void deferFonts() {
        ArtClass typeface = runtime.findClass("android/graphics/Typeface");
        runtime.skipFirstCall(typeface, "setSystemFontMap", runtime.findClass("android/os/SharedMemory")); // by handleBindApplication
        runtime.replaceInitializer(typeface, "init", _call -> { // instead of warming up a cache for other processes
            typeface.callStatic("loadPreinstalledSystemFontMap()V");
            fontsLoaded = true;
            return null;
        });
        runtime.findClass("android/graphics/Paint").replace("nInit()J", call -> { // its native code takes the default font without that class
            if (!fontsLoaded) {
                typeface.getStaticField("DEFAULT:Landroid/graphics/Typeface;");
            }
            return call.callOriginal();
        });
    }

    /**
     * The feature flags of the whole system take a while to read. The parser of packages does that for an element of the manifest that
     * asks for one, which that of an app hardly has.
     */
    private void deferFeatureFlags() {
        ArtClass flags = runtime.findClass("com/android/internal/pm/pkg/component/AconfigFlags");
        List<ArtCall> files = new ArrayList<>();
        flags.replace("loadAconfigDefaultValues([B)V", call -> {
            files.add(call);
            return null;
        });
        flags.replace("getFlagValue(Ljava/lang/String;)Ljava/lang/Boolean;", call -> {
            files.forEach(file -> file.callOriginal(file.getArgs()));
            files.clear();
            return call.callOriginal(call.getArgs());
        });
    }

    private ArtObject getConfiguration() {
        ArtObject configuration = runtime.findClass("android/content/res/Configuration").newObject("()V");
        configuration.call("setToDefaults()V");
        ArtObject locale = runtime.findClass("java/util/Locale").callStatic("getDefault()Ljava/util/Locale;");
        configuration.call("setLocale(Ljava/util/Locale;)V", locale);
        configuration.setField("densityDpi:I", DefaultServices.DENSITY);
        return configuration;
    }

    /**
     * As Looper.loop(), which never returns.
     *
     * @param millis how long to wait for messages, 0 for those that are due
     */
    void runMessages(long millis) {
        endReached = false;
        handler.call("postDelayed(Ljava/lang/Runnable;J)Z", end, millis);
        try {
            ArtClass binder = runtime.findClass("android/os/Binder");
            binder.callStatic("clearCallingIdentity()J"); // the second call tells that the first one has set it
            long identity = binder.callStatic("clearCallingIdentity()J");
            while (!endReached) {
                mainLooper.getType().callStatic("loopOnce(Landroid/os/Looper;JI)Z", mainLooper, identity, NO_THRESHOLD);
            }
        } finally {
            handler.call("removeCallbacks(Ljava/lang/Runnable;)V", end); // still there when a message has thrown
        }
    }

    private static final int NO_THRESHOLD = -1; // for the log of slow messages

    ArtObject getContext() {
        return thread.getField(APPLICATION);
    }

    private static final String APPLICATION = "mInitialApplication:Landroid/app/Application;";
    private static final String COMPONENT_FACTORY = "appComponentFactory:Ljava/lang/String;";

    private ArtObject getApplicationInfo() {
        return loadedApk.call("getApplicationInfo()Landroid/content/pm/ApplicationInfo;");
    }

    private boolean codeStarted;

    /**
     * The first code of the app that runs is its component factory, which can make another class loader. Until then the process has that
     * of Android.
     */
    private void startCode() {
        if (codeStarted) {
            return;
        }
        codeStarted = true;
        ArtObject factory = loadedApk.call("createAppFactory(Landroid/content/pm/ApplicationInfo;Ljava/lang/ClassLoader;)Landroid/app/AppComponentFactory;",
                getApplicationInfo(), getDefaultClassLoader());
        loadedApk.setField("mAppComponentFactory:Landroid/app/AppComponentFactory;", factory);
        loadedApk.setField("mClassLoader:Ljava/lang/ClassLoader;", null);
        getClassLoader(); // has the factory make it
    }

    private ArtObject getDefaultClassLoader() {
        return loadedApk.getField("mDefaultClassLoader:Ljava/lang/ClassLoader;");
    }

    private ArtObject getClassLoader() {
        return loadedApk.call("getClassLoader()Ljava/lang/ClassLoader;");
    }

    private boolean hasApplication; // that of the app

    ArtObject getApplication() {
        if (!hasApplication) {
            startCode();
            ArtObject context = getContext();
            loadedApk.setField("mApplication:Landroid/app/Application;", null);
            loadedApk.getType().<ArtObject>getStaticField("sApplications:Landroid/util/ArrayMap;").call("clear()V");
            thread.<ArtObject>getField("mAllApplications:Ljava/util/ArrayList;").call("remove(Ljava/lang/Object;)Z", context);
            thread.setField(APPLICATION, loadedApk.call("makeApplicationInner(ZLandroid/app/Instrumentation;)Landroid/app/Application;", false, null));
            hasApplication = true;
        }
        return getContext();
    }

    /**
     * @param app that the module is in
     */
    void loadXposedModule(XposedModule module, InstalledApp app) {
        if (xposed == null) {
            xposed = new XposedFramework(runtime, emulator);
        }
        xposed.addLibraries(module.libraries);
        String processName = thread.call("getProcessName()Ljava/lang/String;");
        if (module.targetApi == 0) {
            startCode();
            xposed.load(app, module.classNames, processName, getApplicationInfo(), getClassLoader());
            return;
        }
        InstalledPackage installed = new InstalledPackage(module.apk.getPackageName(), app.getApkPaths(), app.getLibraryDirectory(), module.apk.getTargetSdkVersion());
        ArtObject loaded = xposed.load(module, PackageServices.getApplicationInfo(packages.getPackageInfo(installed, 0)), processName);
        loaded.call("packageLoaded(Landroid/content/pm/ApplicationInfo;Ljava/lang/ClassLoader;)V", getApplicationInfo(), getDefaultClassLoader());
        startCode();
        loaded.call("packageReady(Landroid/content/pm/ApplicationInfo;Ljava/lang/ClassLoader;Landroid/app/AppComponentFactory;Ljava/lang/ClassLoader;)V",
                getApplicationInfo(), getDefaultClassLoader(), loadedApk.call("getAppFactory()Landroid/app/AppComponentFactory;"), getClassLoader());
    }

    private XposedFramework xposed;

    void startProviders(String... classNames) {
        ArtObject application = getApplication();
        List<ArtObject> providers = packages.getProviders();
        if (classNames.length > 0) {
            Map<String, ArtObject> byName = providers.stream().collect(Collectors.toMap(PackageServices::getName, Function.identity()));
            providers = Arrays.stream(classNames).map(className -> {
                ArtObject provider = byName.get(className.replace('/', '.'));
                if (provider == null) {
                    throw new IllegalArgumentException("The app has no content provider " + className + ", but " + byName.keySet());
                }
                return provider;
            }).collect(Collectors.toList());
        }
        startProviders(application, providers);
    }

    private void startProviders(ArtObject context, List<ArtObject> providers) {
        Object[] others = providers.stream().filter(provider -> getProviderRecord(provider) == null).toArray();
        thread.call("installContentProviders(Landroid/content/Context;Ljava/util/List;)V", context,
                runtime.findClass("java/util/Arrays").callStatic("asList([Ljava/lang/Object;)Ljava/util/List;", (Object) others));
    }

    /**
     * @return null for one that has not started
     */
    private ArtObject getProviderRecord(ArtObject provider) {
        ArtObject name = provider.call("getComponentName()Landroid/content/ComponentName;");
        return thread.<ArtObject>getField("mLocalProvidersByName:Landroid/util/ArrayMap;").call("get(Ljava/lang/Object;)Ljava/lang/Object;", name);
    }

    /**
     * For a provider that the app uses before it starts, which cannot happen on a device.
     *
     * @return null when the app has none with that authority
     */
    private ArtObject startProvider(String authority) {
        ArtObject provider = packages.findProvider(authority);
        if (provider == null) {
            return null;
        }
        startCode();
        startProviders(getContext(), Collections.singletonList(provider));
        return getProviderRecord(provider).getField("mHolder:Landroid/app/ContentProviderHolder;");
    }

}
