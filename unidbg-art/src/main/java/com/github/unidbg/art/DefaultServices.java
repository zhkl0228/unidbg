package com.github.unidbg.art;

import java.util.Arrays;

/**
 * What the services of the system answer that every app needs, for a phone with this one app.
 */
final class DefaultServices {

    static final int DENSITY = 420, WIDTH = 1080, HEIGHT = 2400; // of the display

    private static final int PERMISSION_GRANTED = 0, PERMISSION_DENIED = -1;
    private static final int GET_PERMISSIONS = 0x1000;
    private static final int STATE_ON = 2; // of a display
    private static final float REFRESH_RATE = 60;

    private final ArtRuntime runtime;
    private final SystemServices services;
    private final InstalledPackage app;
    private final int uid;

    DefaultServices(ArtRuntime runtime, SystemServices services, InstalledPackage app) {
        this.runtime = runtime;
        this.services = services;
        this.app = app;
        this.uid = runtime.findClass("android/os/Process").callStatic("myUid()I");

        answerForActivities();
        answerForPackages();
        answerForDisplay();
        answerForSensors();
        answerForSettings();
        services.answerByDefault("android/os/storage/IStorageManager", "getVolumeList(ILjava/lang/String;I)[Landroid/os/storage/StorageVolume;", _call -> new Object[]{getStorage()});
        services.answerByDefault("android/os/storage/IStorageManager", "mkdirs(Ljava/lang/String;Ljava/lang/String;)V",
                call -> runtime.findClass("java/io/File").newObject("(Ljava/lang/String;)V", call.<Object>getArg(1)).call("mkdirs()Z"));
        answerForSubscriptions();
        services.answerByDefault("android/net/IConnectivityManager", "getProxyForNetwork(Landroid/net/Network;)Landroid/net/ProxyInfo;", _call -> null);
        services.answerByDefault("android/os/INetworkManagementService", "setUidCleartextNetworkPolicy(II)V", _call -> null);
        // The first message of the main thread, for something that never calls back
        services.answerByDefault("android/view/contentcapture/IContentCaptureManager", "registerContentCaptureOptionsCallback(Ljava/lang/String;Landroid/view/contentcapture/IContentCaptureOptionsCallback;)V", _call -> null);
        services.answerByDefault("android/os/IUserManager", "isUserUnlockingOrUnlocked(I)Z", _call -> true);
        services.answerByDefault("android/net/wifi/IWifiManager", "getVerboseLoggingLevel()I", _call -> 0);
    }

    private void answerForActivities() {
        String manager = "android/app/IActivityManager";
        services.answerByDefault(manager, "attachApplication(Landroid/app/IApplicationThread;J)V", _call -> null); // AppProcess goes on itself
        services.answerByDefault(manager, "finishAttachApplication(JJ)V", _call -> null);
        // Nobody sends anything, so there is no intent that was sent before either
        services.answerByDefault(manager, "registerReceiverWithFeature(Landroid/app/IApplicationThread;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/content/IIntentReceiver;Landroid/content/IntentFilter;Ljava/lang/String;II)Landroid/content/Intent;", _call -> null);
        services.answerByDefault(manager, "checkPermissionForDevice(Ljava/lang/String;III)I", call -> checkPermission(call.getArg(0), call.getArg(2)));
    }

    /**
     * An app has what its manifest asks for.
     */
    private int checkPermission(String permission, int owner) {
        String[] requested = owner == uid ? getPackageInfo(GET_PERMISSIONS).getField("requestedPermissions:[Ljava/lang/String;") : null;
        return requested != null && Arrays.asList(requested).contains(permission) ? PERMISSION_GRANTED : PERMISSION_DENIED;
    }

    private void answerForPackages() {
        String manager = "android/content/pm/IPackageManager";
        services.answerByDefault(manager, "getPackagesForUid(I)[Ljava/lang/String;", call -> call.<Integer>getArg(0) == uid ? new String[]{app.name} : null);
        services.answerByDefault(manager, "getPackageInfo(Ljava/lang/String;JI)Landroid/content/pm/PackageInfo;",
                call -> app.name.equals(call.getArg(0)) ? getPackageInfo(call.getArg(1)) : null);
        services.answerByDefault(manager, "getApplicationInfo(Ljava/lang/String;JI)Landroid/content/pm/ApplicationInfo;",
                call -> app.name.equals(call.getArg(0)) ? getApplicationInfo(getPackageInfo(call.getArg(1))) : null);
        services.answerByDefault(manager, "hasSystemFeature(Ljava/lang/String;I)Z", call -> hasFeature(call.getArg(0), call.getArg(1)));
        services.answerByDefault(manager, "notifyDexLoad(Ljava/lang/String;Ljava/util/Map;Ljava/lang/String;)V", _call -> null); // so that the system compiles them
        services.answerByDefault("android/permission/IPermissionManager", "getSplitPermissions()Ljava/util/List;",
                _call -> runtime.findClass("android/permission/PermissionManager").callStatic("splitPermissionInfoListToParcelableList(Ljava/util/List;)Ljava/util/List;",
                        getSystemConfig().<ArtObject>call("getSplitPermissions()Ljava/util/ArrayList;")));
    }

    /**
     * @return what the files in /system/etc/permissions tell of the system
     */
    private ArtObject getSystemConfig() {
        if (systemConfig == null) {
            ArtObject server = runtime.findClass("dalvik/system/PathClassLoader").newObject("(Ljava/lang/String;Ljava/lang/ClassLoader;)V", "/system/framework/services.jar", null);
            ArtClass type = server.call("loadClass(Ljava/lang/String;)Ljava/lang/Class;", "com.android.server.SystemConfig");
            systemConfig = type.newObject("()V");
        }
        return systemConfig;
    }

    private ArtObject systemConfig;

    private boolean hasFeature(String name, int version) {
        ArtObject features = getSystemConfig().call("getAvailableFeatures()Landroid/util/ArrayMap;");
        ArtObject feature = features.call("get(Ljava/lang/Object;)Ljava/lang/Object;", name);
        return feature != null && feature.<Integer>getField("version:I") >= version;
    }

    /**
     * @param flags those of android.content.pm.PackageManager
     */
    ArtObject getPackageInfo(long flags) {
        ArtObject context = runtime.findClass("android/app/ActivityThread").<ArtObject>callStatic("currentActivityThread()Landroid/app/ActivityThread;")
                .call("getSystemContext()Landroid/app/ContextImpl;");
        ArtObject manager = context.call("getPackageManager()Landroid/content/pm/PackageManager;");
        ArtObject flagsObject = runtime.findClass("android/content/pm/PackageManager$PackageInfoFlags").callStatic("of(J)Landroid/content/pm/PackageManager$PackageInfoFlags;", flags);
        ArtObject info = manager.call("getPackageArchiveInfo(Ljava/lang/String;Landroid/content/pm/PackageManager$PackageInfoFlags;)Landroid/content/pm/PackageInfo;", app.getDirectory(), flagsObject);
        if (info == null) {
            throw new IllegalStateException("Android does not install an APK like that of " + app.name + ", the log tells why: flags=0x" + Long.toHexString(flags));
        }

        // What the installation adds to that
        ArtObject application = getApplicationInfo(info);
        String dataDirectory = app.getDataDirectory();
        application.setField("uid:I", uid);
        application.setField("dataDir:Ljava/lang/String;", dataDirectory);
        application.setField("credentialProtectedDataDir:Ljava/lang/String;", dataDirectory);
        application.setField("deviceProtectedDataDir:Ljava/lang/String;", dataDirectory.replace("/user/", "/user_de/"));
        application.setField("nativeLibraryDir:Ljava/lang/String;", app.libraries);
        application.setField("primaryCpuAbi:Ljava/lang/String;", "arm64-v8a");
        return info;
    }

    static ArtObject getApplicationInfo(ArtObject packageInfo) {
        return packageInfo.getField("applicationInfo:Landroid/content/pm/ApplicationInfo;");
    }

    private void answerForDisplay() {
        String manager = "android/hardware/display/IDisplayManager";
        services.answerByDefault(manager, "getPreferredWideGamutColorSpaceId()I", _call -> 0); // sRGB
        services.answerByDefault(manager, "getOverlaySupport()Landroid/hardware/OverlayProperties;", _call -> null);
        services.answerByDefault(manager, "getDisplayInfo(I)Landroid/view/DisplayInfo;", call -> call.<Integer>getArg(0) == 0 ? getDisplayInfo() : null);
    }

    /**
     * There are none. The native code for them asks their service itself, so it does not run.
     */
    private void answerForSensors() {
        ArtClass manager = runtime.findClass("android/hardware/SystemSensorManager");
        manager.replace("nativeCreate(Ljava/lang/String;)J", _call -> 0);
        manager.replace("nativeGetDefaultDeviceSensorAtIndex(JLandroid/hardware/Sensor;I)Z", _call -> false);
        manager.replace("nativeGetDynamicSensors(JLjava/util/List;)V", _call -> null);
    }

    private static final int NO_SUBSCRIPTION = -1; // for SubscriptionManager also the slot and the phone that there are not

    /**
     * No SIM card is in the phone.
     */
    private void answerForSubscriptions() {
        String manager = "com/android/internal/telephony/ISub";
        for (String method : new String[]{"getDefaultSubIdAsUser(I)I", "getDefaultDataSubId()I", "getDefaultSmsSubIdAsUser(I)I", "getDefaultVoiceSubIdAsUser(I)I",
                "getActiveDataSubscriptionId()I", "getSlotIndex(I)I", "getPhoneId(I)I"}) {
            services.answerByDefault(manager, method, _call -> NO_SUBSCRIPTION);
        }
    }

    private static final int SYSTEM_UID = 1000;
    private static final String SETTINGS = "settings", GET = "GET_";

    private void answerForSettings() {
        services.answerByDefault("android/app/IActivityManager", "getContentProvider(Landroid/app/IApplicationThread;Ljava/lang/String;Ljava/lang/String;IZ)Landroid/app/ContentProviderHolder;",
                call -> SETTINGS.equals(call.getArg(2)) ? getSettings() : null);
        services.answerByDefault("android/content/IContentProvider", "call(Landroid/content/AttributionSource;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/os/Bundle;)Landroid/os/Bundle;", call -> {
            String command = call.getArg(2);
            if (!SETTINGS.equals(call.getArg(1)) || !command.startsWith(GET)) {
                throw new UnsupportedOperationException(command + " of the content provider " + call.getArg(1));
            }
            ArtObject answer = runtime.findClass("android/os/Bundle").newObject("()V");
            answer.call("putString(Ljava/lang/String;Ljava/lang/String;)V", "value", services.getSetting(command.substring(GET.length()), call.getArg(3)));
            return answer;
        });
    }

    private ArtObject getSettings() {
        ArtObject info = runtime.findClass("android/content/pm/ProviderInfo").newObject("()V");
        info.setField("authority:Ljava/lang/String;", SETTINGS);
        info.setField("packageName:Ljava/lang/String;", "com.android.providers.settings");
        info.setField("name:Ljava/lang/String;", "com.android.providers.settings.SettingsProvider");
        ArtObject application = runtime.findClass("android/content/pm/ApplicationInfo").newObject("()V");
        application.setField("uid:I", SYSTEM_UID);
        info.setField("applicationInfo:Landroid/content/pm/ApplicationInfo;", application);
        ArtObject holder = runtime.findClass("android/app/ContentProviderHolder").newObject("(Landroid/content/pm/ProviderInfo;)V", info);
        holder.setField("provider:Landroid/content/IContentProvider;", runtime.getHostObjects().createService("android.content.IContentProvider"));
        holder.setField("noReleaseNeeded:Z", true);
        return holder;
    }

    /**
     * @return the shared storage, which has a directory for each app
     */
    private ArtObject getStorage() {
        ArtObject directory = runtime.findClass("java/io/File").newObject("(Ljava/lang/String;)V", InstalledPackage.STORAGE);
        ArtObject user = runtime.findClass("android/os/UserHandle").getStaticField("SYSTEM:Landroid/os/UserHandle;");
        ArtObject builder = runtime.findClass("android/os/storage/StorageVolume$Builder")
                .newObject("(Ljava/lang/String;Ljava/io/File;Ljava/lang/String;Landroid/os/UserHandle;Ljava/lang/String;)V", "emulated;0", directory, "Internal storage", user, "mounted");
        builder.call("setPrimary(Z)Landroid/os/storage/StorageVolume$Builder;", true);
        builder.call("setEmulated(Z)Landroid/os/storage/StorageVolume$Builder;", true);
        return builder.call("build()Landroid/os/storage/StorageVolume;");
    }

    private ArtObject getDisplayInfo() {
        ArtObject info = runtime.findClass("android/view/DisplayInfo").newObject("()V");
        for (String width : new String[]{"appWidth", "smallestNominalAppWidth", "largestNominalAppWidth", "logicalWidth"}) {
            info.setField(width + ":I", WIDTH);
        }
        for (String height : new String[]{"appHeight", "smallestNominalAppHeight", "largestNominalAppHeight", "logicalHeight"}) {
            info.setField(height + ":I", HEIGHT);
        }
        info.setField("logicalDensityDpi:I", DENSITY);
        info.setField("physicalXDpi:F", DENSITY);
        info.setField("physicalYDpi:F", DENSITY);
        info.setField("renderFrameRate:F", REFRESH_RATE);
        info.setField("state:I", STATE_ON);
        return info;
    }

}
