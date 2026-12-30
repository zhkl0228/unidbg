package com.github.unidbg.art;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.hook.hookzz.Dobby;
import com.github.unidbg.linux.AndroidElfLoader;
import com.github.unidbg.linux.android.dvm.InstalledApp;
import com.github.unidbg.linux.file.ByteArrayFileIO;

/**
 * Runs modules for the APIs of Xposed, whose classes are in src/main/xposed.
 */
final class XposedFramework {

    private static final String LIBRARY = "/data/adb/xposed/libxposed.so"; // below a directory that an app may load libraries from

    private final AndroidEmulator emulator;
    private final ArtObject classLoader;

    XposedFramework(ArtRuntime runtime, AndroidEmulator emulator) {
        this.emulator = emulator;
        byte[] library = ArtRuntime.readResource("libxposed.so");
        emulator.getSyscallHandler().addIOResolver((_emulator, pathname, oflags) -> pathname.equals(LIBRARY) ? FileResult.fallback(new ByteArrayFileIO(oflags, pathname, library)) : null);

        ArtObject system = runtime.findClass("java/lang/BootClassLoader").callStatic("getInstance()Ljava/lang/BootClassLoader;");
        this.classLoader = runtime.createClassLoader("xposed.dex", system);
        ArtClass hookedMethod = loadClass("com.github.unidbg.xposed.HookedMethod");
        runtime.findClass("java/lang/Runtime").<ArtObject>callStatic("getRuntime()Ljava/lang/Runtime;").call("load0(Ljava/lang/Class;Ljava/lang/String;)V", hookedMethod, LIBRARY);
        hookedMethod.replace("setFunction(Ljava/lang/reflect/Executable;J)V", call -> {
            runtime.setFunction(call.getArg(0), call.getArg(1));
            return null;
        });
        hookedMethod.replace("copy(Ljava/lang/reflect/Executable;Ljava/lang/reflect/Method;)V", call -> {
            runtime.copyMethod(call.getArg(0), call.getArg(1));
            return null;
        });
        hookedMethod.replace("deoptimize(Ljava/lang/reflect/Executable;)Z", call -> runtime.deoptimize(call.getArg(0)));
        hookedMethod.replace("findInitializer(Ljava/lang/Class;)J", call -> runtime.findInitializer(call.getArg(0)));
    }

    private ArtClass loadClass(String name) {
        return classLoader.call("loadClass(Ljava/lang/String;)Ljava/lang/Class;", name);
    }

    private ArtClass nativeLibraries;

    /**
     * Lets libraries of a module hook native code. To be called before the module runs, as it loads them itself.
     */
    void addLibraries(String[] names) {
        if (names.length > 0 && nativeLibraries == null) {
            nativeLibraries = loadClass("com.github.unidbg.xposed.NativeLibraries");
            long hook = Dobby.getInstance(emulator).getHookFunction();
            ((AndroidElfLoader) emulator.getMemory()).setOpenListener(nativeLibraries.<Long>callStatic("start(J)J", hook));
        }
        for (String name : names) {
            nativeLibraries.callStatic("add(Ljava/lang/String;)V", name);
        }
    }

    /**
     * Loads a module for the API of XposedBridge.
     *
     * @param classNames those of the module that Xposed starts
     * @param info       that of the app whose process this is
     * @param loader     the class loader of the app
     */
    void load(InstalledApp module, String[] classNames, String processName, ArtObject info, ArtObject loader) {
        loadClass("de.robv.android.xposed.XposedInit")
                .callStatic("loadModule(Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;Ljava/lang/String;Landroid/content/pm/ApplicationInfo;Ljava/lang/ClassLoader;)V",
                        module.getApkPaths().get(0), module.getLibraryDirectory(), classNames, processName, info, loader);
    }

    /**
     * Loads a module for the API of LSPosed.
     *
     * @param info that of the module
     * @return the module, which is to be told when the app is loaded
     */
    ArtObject load(XposedModule module, ArtObject info, String processName) {
        return loadClass("com.github.unidbg.xposed.LoadedModule")
                .newObject("(Landroid/content/pm/ApplicationInfo;[Ljava/lang/String;IZLjava/lang/String;)V", info, module.classNames, module.targetApi, module.passthrough, processName);
    }

}
