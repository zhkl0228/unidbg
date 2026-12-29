package com.github.unidbg.art;

import java.util.function.Function;

/**
 * What the services of the system answer that every app needs, besides {@link PackageServices}.
 */
final class DefaultServices {

    static final int DENSITY = 420, WIDTH = 1080, HEIGHT = 2400; // of the display

    private static final int STATE_ON = 2; // of a display
    private static final float REFRESH_RATE = 60;

    private final ArtRuntime runtime;
    private final SystemServices services;
    private final PackageServices packages;
    private final Function<String, ArtObject> providers;

    /**
     * @param providers gives the ContentProviderHolder for an authority of the app, or null
     */
    DefaultServices(ArtRuntime runtime, SystemServices services, PackageServices packages, Function<String, ArtObject> providers) {
        this.runtime = runtime;
        this.services = services;
        this.packages = packages;
        this.providers = providers;

        answerForActivities();
        answerForProviders();
        answerForDisplay();
        answerForSensors();
        services.answerByDefault("android/os/storage/IStorageManager", "getVolumeList(ILjava/lang/String;I)[Landroid/os/storage/StorageVolume;", _call -> new Object[]{getStorage()});
        services.answerByDefault("android/os/storage/IStorageManager", "mkdirs(Ljava/lang/String;Ljava/lang/String;)V",
                call -> runtime.findClass("java/io/File").newObject("(Ljava/lang/String;)V", call.<Object>getArg(1)).call("mkdirs()Z"));
        answerForSubscriptions();
        services.answerByDefault("android/net/IConnectivityManager", "getProxyForNetwork(Landroid/net/Network;)Landroid/net/ProxyInfo;", _call -> null);
        services.answerByDefault("android/os/INetworkManagementService", "setUidCleartextNetworkPolicy(II)V", _call -> null);
        // The first message of the main thread, for something that never calls back
        services.answerByDefault("android/view/contentcapture/IContentCaptureManager", "registerContentCaptureOptionsCallback(Ljava/lang/String;Landroid/view/contentcapture/IContentCaptureOptionsCallback;)V", _call -> null);
        services.answerByDefault("android/os/IUserManager", "isUserUnlockingOrUnlocked(I)Z", _call -> true);
        services.answerByDefault("android/os/IUserManager", "isUserUnlocked(I)Z", _call -> true);
        services.answerByDefault("android/net/wifi/IWifiManager", "getVerboseLoggingLevel()I", _call -> 0);
    }

    private void answerForActivities() {
        String manager = "android/app/IActivityManager";
        services.answerByDefault(manager, "attachApplication(Landroid/app/IApplicationThread;J)V", _call -> null); // AppProcess goes on itself
        services.answerByDefault(manager, "finishAttachApplication(JJ)V", _call -> null);
        // Nobody sends anything, so there is no intent that was sent before either
        services.answerByDefault(manager, "registerReceiverWithFeature(Landroid/app/IApplicationThread;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Landroid/content/IIntentReceiver;Landroid/content/IntentFilter;Ljava/lang/String;II)Landroid/content/Intent;", _call -> null);
        services.answerByDefault(manager, "checkPermissionForDevice(Ljava/lang/String;III)I", call -> packages.checkPermission(call.getArg(0), call.getArg(2)));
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

    private void answerForProviders() {
        String manager = "android/app/IActivityManager";
        services.answerByDefault(manager, "getContentProvider(Landroid/app/IApplicationThread;Ljava/lang/String;Ljava/lang/String;IZ)Landroid/app/ContentProviderHolder;",
                call -> SETTINGS.equals(call.getArg(2)) ? getSettings() : providers.apply(call.getArg(2)));
        services.answerByDefault(manager, "publishContentProviders(Landroid/app/IApplicationThread;Ljava/util/List;)V", _call -> null); // for other apps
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
