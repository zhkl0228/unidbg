package de.robv.android.xposed;

import android.content.pm.ApplicationInfo;
import android.util.Log;

import java.util.ArrayList;
import java.util.List;

import dalvik.system.PathClassLoader;
import de.robv.android.xposed.XposedBridge.CopyOnWriteSortedSet;
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam;

/**
 * Starts a module in the process of an app. What the module throws then is not only logged, as on a
 * device: the caller gets it.
 */
final class XposedInit {
	private XposedInit() {}

	/**
	 * @param libraryPath the directory with the native libraries of the module
	 * @param classNames  what assets/xposed_init has
	 * @param classLoader that of the app
	 */
	static void loadModule(String apk, String libraryPath, String[] classNames,
			String processName, ApplicationInfo appInfo, ClassLoader classLoader) throws Throwable {
		ClassLoader moduleClassLoader = new PathClassLoader(apk, libraryPath, XposedBridge.BOOTCLASSLOADER);
		List<IXposedHookLoadPackage> hooks = new ArrayList<>();
		for (String className : classNames) {
			IXposedMod module = (IXposedMod) moduleClassLoader.loadClass(className).newInstance();
			if (module instanceof IXposedHookZygoteInit) {
				IXposedHookZygoteInit.StartupParam param = new IXposedHookZygoteInit.StartupParam();
				param.modulePath = apk;
				((IXposedHookZygoteInit) module).initZygote(param);
			}
			if (module instanceof IXposedHookLoadPackage)
				hooks.add((IXposedHookLoadPackage) module);
			if (module instanceof IXposedHookInitPackageResources)
				Log.w(XposedBridge.TAG, className + " cannot replace resources of the app, handleInitPackageResources is not called");
		}

		LoadPackageParam param = new LoadPackageParam(new CopyOnWriteSortedSet<>());
		param.packageName = appInfo.packageName;
		param.processName = processName;
		param.classLoader = classLoader;
		param.appInfo = appInfo;
		param.isFirstApplication = true;
		for (IXposedHookLoadPackage hook : hooks)
			hook.handleLoadPackage(param);
	}
}
