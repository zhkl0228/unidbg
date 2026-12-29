package com.github.unidbg.art;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.linux.android.dvm.InstalledApp;
import com.github.unidbg.linux.file.ByteArrayFileIO;

/**
 * Runs modules for the API of Xposed, whose classes are in src/main/xposed.
 */
final class XposedFramework {

    private static final String LIBRARY = "/data/adb/xposed/libxposed.so"; // below a directory that an app may load libraries from

    private final ArtClass init;

    XposedFramework(ArtRuntime runtime, AndroidEmulator emulator) {
        byte[] library = ArtRuntime.readResource("libxposed.so");
        emulator.getSyscallHandler().addIOResolver((_emulator, pathname, oflags) -> pathname.equals(LIBRARY) ? FileResult.fallback(new ByteArrayFileIO(oflags, pathname, library)) : null);

        ArtObject system = runtime.findClass("java/lang/BootClassLoader").callStatic("getInstance()Ljava/lang/BootClassLoader;");
        ArtObject classLoader = runtime.createClassLoader("xposed.dex", system);
        ArtClass hookedMethod = classLoader.call("loadClass(Ljava/lang/String;)Ljava/lang/Class;", "de.robv.android.xposed.HookedMethod");
        runtime.findClass("java/lang/Runtime").<ArtObject>callStatic("getRuntime()Ljava/lang/Runtime;").call("load0(Ljava/lang/Class;Ljava/lang/String;)V", hookedMethod, LIBRARY);
        hookedMethod.replace("install(Ljava/lang/reflect/Executable;JLjava/lang/reflect/Method;)V", call -> {
            runtime.setFunction(call.getArg(0), call.getArg(1), call.getArg(2));
            return null;
        });
        this.init = classLoader.call("loadClass(Ljava/lang/String;)Ljava/lang/Class;", "de.robv.android.xposed.XposedInit");
    }

    /**
     * @param classNames those of the module that Xposed starts
     * @param loadedApk  what the process has of the app, an android.app.LoadedApk
     */
    void load(InstalledApp module, String[] classNames, String processName, ArtObject loadedApk) {
        init.callStatic("loadModule(Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;Landroid/content/pm/ApplicationInfo;Ljava/lang/ClassLoader;)V",
                module.getApkPaths().get(0), module.getLibraryDirectory(), classNames, processName,
                loadedApk.call("getApplicationInfo()Landroid/content/pm/ApplicationInfo;"), loadedApk.call("getClassLoader()Ljava/lang/ClassLoader;"));
    }

}
