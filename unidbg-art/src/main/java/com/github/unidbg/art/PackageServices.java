package com.github.unidbg.art;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Properties;
import java.util.stream.Collectors;

/**
 * What the package manager answers, for a phone with this one app.
 */
final class PackageServices {

    private static final int PERMISSION_GRANTED = 0, PERMISSION_DENIED = -1;
    private static final int GET_PERMISSIONS = 0x1000, MATCH_DISABLED_COMPONENTS = 0x200;

    private final ArtRuntime runtime;
    private final SystemConfiguration configuration;
    private final InstalledPackage app;
    private final int uid;
    private final Properties features = readFeatures();

    PackageServices(ArtRuntime runtime, SystemServices services, SystemConfiguration configuration, InstalledPackage app) {
        this.runtime = runtime;
        this.configuration = configuration;
        this.app = app;
        this.uid = runtime.findClass("android/os/Process").callStatic("myUid()I");
        answer(services);
    }

    /**
     * An app has what its manifest asks for.
     */
    int checkPermission(String permission, int owner) {
        String[] requested = owner == uid ? getPackageInfo(app, GET_PERMISSIONS).getField("requestedPermissions:[Ljava/lang/String;") : null;
        return requested != null && Arrays.asList(requested).contains(permission) ? PERMISSION_GRANTED : PERMISSION_DENIED;
    }

    private void answer(SystemServices services) {
        String manager = "android/content/pm/IPackageManager";
        services.answerByDefault(manager, "getPackagesForUid(I)[Ljava/lang/String;", call -> call.<Integer>getArg(0) == uid ? new String[]{app.name} : null);
        services.answerByDefault(manager, "getPackageInfo(Ljava/lang/String;JI)Landroid/content/pm/PackageInfo;",
                call -> app.name.equals(call.getArg(0)) ? getPackageInfo(app, call.getArg(1)) : null);
        services.answerByDefault(manager, "getApplicationInfo(Ljava/lang/String;JI)Landroid/content/pm/ApplicationInfo;",
                call -> app.name.equals(call.getArg(0)) ? getApplicationInfo(getPackageInfo(app, call.getArg(1))) : null);
        for (Component component : Component.values()) {
            services.answerByDefault(manager, component.method + "(Landroid/content/ComponentName;JI)" + component.type, call -> getComponentInfo(component, call.getArg(0), call.getArg(1)));
        }
        services.answerByDefault(manager, "hasSystemFeature(Ljava/lang/String;I)Z", call -> hasFeature(call.getArg(0), call.getArg(1)));
        services.answerByDefault(manager, "notifyDexLoad(Ljava/lang/String;Ljava/util/Map;Ljava/lang/String;)V", _call -> null); // so that the system compiles them
        services.answerByDefault("android/permission/IPermissionManager", "getSplitPermissions()Ljava/util/List;", _call -> getSplitPermissions());
    }

    private ArtObject getSplitPermissions() {
        ArtObject permissions = runtime.findClass("java/util/ArrayList").newObject("()V");
        for (SystemConfiguration.SplitPermission each : configuration.getSplitPermissions()) {
            ArtObject added = runtime.findClass("java/util/Collections").callStatic("singletonList(Ljava/lang/Object;)Ljava/util/List;", each.newPermission);
            permissions.call("add(Ljava/lang/Object;)Z", runtime.findClass("android/content/pm/permission/SplitPermissionInfoParcelable")
                    .newObject("(Ljava/lang/String;Ljava/util/List;I)V", each.name, added, each.targetSdk));
        }
        return permissions;
    }

    private static Properties readFeatures() {
        try (InputStream resource = PackageServices.class.getResourceAsStream("features.properties")) {
            Properties features = new Properties();
            features.load(Objects.requireNonNull(resource));
            return features;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private boolean hasFeature(String name, int version) {
        String existing = features.getProperty(name);
        return existing != null && Integer.parseInt(existing) >= version;
    }

    /**
     * @param installed the app, or one that the package manager keeps from it
     * @param flags     those of android.content.pm.PackageManager
     */
    ArtObject getPackageInfo(InstalledPackage installed, long flags) {
        ArtObject context = runtime.findClass("android/app/ActivityThread").<ArtObject>callStatic("currentActivityThread()Landroid/app/ActivityThread;")
                .call("getSystemContext()Landroid/app/ContextImpl;");
        ArtObject manager = context.call("getPackageManager()Landroid/content/pm/PackageManager;");
        ArtObject flagsObject = runtime.findClass("android/content/pm/PackageManager$PackageInfoFlags").callStatic("of(J)Landroid/content/pm/PackageManager$PackageInfoFlags;", flags);
        ArtObject info = manager.call("getPackageArchiveInfo(Ljava/lang/String;Landroid/content/pm/PackageManager$PackageInfoFlags;)Landroid/content/pm/PackageInfo;", installed.getDirectory(), flagsObject);
        if (info == null) {
            throw new IllegalStateException("Android does not install an APK like that of " + installed.name + ", the log tells why: flags=0x" + Long.toHexString(flags));
        }

        // What the installation adds to that
        ArtObject application = getApplicationInfo(info);
        String dataDirectory = installed.getDataDirectory();
        application.setField("uid:I", installed == app ? uid : uid + 1);
        application.setField("dataDir:Ljava/lang/String;", dataDirectory);
        application.setField("credentialProtectedDataDir:Ljava/lang/String;", dataDirectory);
        application.setField("deviceProtectedDataDir:Ljava/lang/String;", dataDirectory.replace("/user/", "/user_de/"));
        application.setField("nativeLibraryDir:Ljava/lang/String;", installed.libraries);
        application.setField("primaryCpuAbi:Ljava/lang/String;", "arm64-v8a");
        if ((flags & MATCH_DISABLED_COMPONENTS) == 0) {
            for (Component component : Component.values()) {
                removeDisabled(info, component.name + ":[" + component.type);
            }
        }
        return info;
    }

    private static void removeDisabled(ArtObject info, String field) {
        Object[] components = info.getField(field);
        if (components != null) {
            info.setField(field, Arrays.stream(components).filter(component -> ((ArtObject) component).<Boolean>getField("enabled:Z")).toArray());
        }
    }

    /**
     * What a package has of its own classes, each with a method of the package manager.
     */
    private enum Component {

        ACTIVITY(1, "activities", "ActivityInfo", "getActivityInfo"),
        RECEIVER(2, "receivers", "ActivityInfo", "getReceiverInfo"),
        SERVICE(4, "services", "ServiceInfo", "getServiceInfo"),
        PROVIDER(8, "providers", "ProviderInfo", "getProviderInfo");

        private final int flag; // for the information of a package, to have them
        private final String name; // of the field with them
        private final String type;
        private final String method;

        Component(int flag, String name, String type, String method) {
            this.flag = flag;
            this.name = name;
            this.type = "Landroid/content/pm/" + type + ";";
            this.method = method;
        }

    }

    private List<ArtObject> getComponents(Component component, long flags) {
        Object[] components = getPackageInfo(app, flags | component.flag).getField(component.name + ":[" + component.type);
        return components == null ? Collections.emptyList() : Arrays.stream(components).map(ArtObject.class::cast).collect(Collectors.toList());
    }

    static String getName(ArtObject component) {
        return component.getField("name:Ljava/lang/String;");
    }

    private ArtObject getComponentInfo(Component component, ArtObject componentName, long flags) {
        if (!app.name.equals(componentName.call("getPackageName()Ljava/lang/String;"))) {
            return null;
        }
        String name = componentName.call("getClassName()Ljava/lang/String;");
        return getComponents(component, flags).stream().filter(info -> getName(info).equals(name)).findFirst().orElse(null);
    }

    private boolean isInMainProcess(ArtObject component) {
        return app.name.equals(component.getField("processName:Ljava/lang/String;"));
    }

    /**
     * @return the content providers of the main process, in the order in which Android starts them
     */
    List<ArtObject> getProviders() {
        return getComponents(Component.PROVIDER, 0).stream().filter(this::isInMainProcess)
                .sorted(Comparator.comparing(provider -> -provider.<Integer>getField("initOrder:I"))).collect(Collectors.toList());
    }

    /**
     * @return null when the app has none with that authority
     */
    ArtObject findProvider(String authority) {
        for (ArtObject provider : getComponents(Component.PROVIDER, 0)) {
            if (Arrays.asList(provider.<String>getField("authority:Ljava/lang/String;").split(";")).contains(authority)) {
                if (!isInMainProcess(provider)) {
                    throw new UnsupportedOperationException("The content provider " + getName(provider) + " runs in another process of the app: " + provider.getField("processName:Ljava/lang/String;"));
                }
                return provider;
            }
        }
        return null;
    }

    static ArtObject getApplicationInfo(ArtObject packageInfo) {
        return packageInfo.getField("applicationInfo:Landroid/content/pm/ApplicationInfo;");
    }

}
