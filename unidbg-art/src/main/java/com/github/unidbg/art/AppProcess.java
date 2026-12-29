package com.github.unidbg.art;

/**
 * What android.app.ActivityThread has of an app, which starts here as on a device: only that this has the part of the activity manager,
 * and that {@link #runMessages} has the part of the loop that waits for messages.
 */
final class AppProcess {

    private final ArtRuntime runtime;
    private final ArtObject thread;
    private final ArtObject loadedApk;
    private final ArtObject mainLooper;
    private final ArtObject handler; // of the main thread
    private final ArtObject end; // comes after the messages that are to run
    private boolean endReached;

    AppProcess(ArtRuntime runtime, SystemServices services, InstalledPackage app) {
        this.runtime = runtime;
        DefaultServices system = new DefaultServices(runtime, services, app);

        // As main() of ActivityThread
        ArtClass activityThread = runtime.findClass("android/app/ActivityThread");
        activityThread.callStatic("initializeMainlineModules()V");
        runtime.findClass("android/os/Looper").callStatic("prepareMainLooper()V");
        this.thread = activityThread.newObject("()V");
        thread.call("attach(ZJ)V", false, 0);

        // What the activity manager sends then
        ArtObject data = runtime.findClass("android/app/ActivityThread$AppBindData").newObject("()V");
        data.setField("processName:Ljava/lang/String;", app.name);
        data.setField("appInfo:Landroid/content/pm/ApplicationInfo;", DefaultServices.getApplicationInfo(system.getPackageInfo(0)));
        data.setField("restrictedBackupMode:Z", true); // without the code of the app
        data.setField("config:Landroid/content/res/Configuration;", getConfiguration());
        data.setField("compatInfo:Landroid/content/res/CompatibilityInfo;",
                runtime.findClass("android/content/res/CompatibilityInfo").getStaticField("DEFAULT_COMPATIBILITY_INFO:Landroid/content/res/CompatibilityInfo;"));
        data.setField("disabledCompatChanges:[J", new long[0]);
        data.setField("mLoggableCompatChanges:[J", new long[0]);
        thread.setField("mCoreSettings:Landroid/os/Bundle;", runtime.findClass("android/os/Bundle").newObject("()V"));
        thread.call("handleBindApplication(Landroid/app/ActivityThread$AppBindData;)V", data);
        this.loadedApk = data.getField("info:Landroid/app/LoadedApk;");

        this.mainLooper = runtime.findClass("android/os/Looper").callStatic("getMainLooper()Landroid/os/Looper;");
        this.handler = runtime.findClass("android/os/Handler").newObject("(Landroid/os/Looper;)V", mainLooper);
        this.end = runtime.getHostObjects().create(runtime.findClass("java/lang/Runnable"), _call -> {
            endReached = true;
            return null;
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
            long identity = runtime.findClass("android/os/Binder").callStatic("clearCallingIdentity()J");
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

    private boolean hasApplication; // that of the app

    ArtObject getApplication() {
        if (!hasApplication) {
            ArtObject context = getContext();
            loadedApk.setField("mApplication:Landroid/app/Application;", null);
            loadedApk.getType().<ArtObject>getStaticField("sApplications:Landroid/util/ArrayMap;").call("clear()V");
            thread.<ArtObject>getField("mAllApplications:Ljava/util/ArrayList;").call("remove(Ljava/lang/Object;)Z", context);
            thread.setField(APPLICATION, loadedApk.call("makeApplicationInner(ZLandroid/app/Instrumentation;)Landroid/app/Application;", false, null));
            hasApplication = true;
        }
        return getContext();
    }

}
