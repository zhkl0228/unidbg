package com.github.unidbg.xposed;

import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import java.io.File;
import java.io.FileNotFoundException;
import java.lang.reflect.Constructor;
import java.lang.reflect.Executable;
import java.lang.reflect.Method;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import de.robv.android.xposed.XposedBridge;
import io.github.libxposed.api.XposedInterface;

/**
 * What a module has of LSPosed.
 */
final class ModuleContext implements XposedInterface {
	private final ApplicationInfo info;
	private final ExceptionMode defaultMode;
	private final File directory; // with what the app of the module gives it
	private final Map<String, SharedPreferences> preferences = new ConcurrentHashMap<>();

	ModuleContext(ApplicationInfo info, ExceptionMode defaultMode) {
		this.info = info;
		this.defaultMode = defaultMode;
		this.directory = new File("/data/adb/xposed", info.packageName);
	}

	ExceptionMode resolve(ExceptionMode mode) {
		return mode == ExceptionMode.DEFAULT ? defaultMode : mode;
	}

	@Override
	public String getFrameworkName() {
		return "unidbg";
	}

	@Override
	public String getFrameworkVersion() {
		return "102.0.0"; // that of the API
	}

	@Override
	public long getFrameworkVersionCode() {
		return LIB_API;
	}

	@Override
	public long getFrameworkProperties() {
		return PROP_CAP_REMOTE;
	}

	@Override
	public HookBuilder hook(Executable origin) {
		return new Hook.Builder(this, origin);
	}

	@Override
	public HookBuilder hookClassInitializer(Class<?> origin) {
		return hook(HookedMethod.getInitializer(origin));
	}

	@Override
	public boolean deoptimize(Executable executable) {
		HookedMethod hooked = HookedMethod.find(executable);
		return HookedMethod.deoptimize(hooked == null ? executable : hooked.original);
	}

	@Override
	public Invoker<?, Method> getInvoker(Method method) {
		return new MethodInvoker.OfMethod(method);
	}

	@Override
	public <T> CtorInvoker<T> getInvoker(Constructor<T> constructor) {
		return new ConstructorInvoker<>(constructor);
	}

	@Override
	public void log(int priority, String tag, String msg) {
		log(priority, tag, msg, null);
	}

	@Override
	public void log(int priority, String tag, String msg, Throwable tr) {
		String trace = tr == null ? "" : "\n" + Log.getStackTraceString(tr);
		Log.println(priority, tag == null ? XposedBridge.TAG : tag, info.packageName + ": " + msg + trace);
	}

	@Override
	public ApplicationInfo getModuleApplicationInfo() {
		return info;
	}

	@Override
	public SharedPreferences getRemotePreferences(String group) {
		return preferences.computeIfAbsent(group, key -> new RemotePreferences(new File(directory, "shared_prefs/" + key + ".xml")));
	}

	private File getFiles() {
		return new File(directory, "files");
	}

	@Override
	public String[] listRemoteFiles() {
		String[] names = getFiles().list();
		return names == null ? new String[0] : names; // when the module gets none, there is no directory
	}

	@Override
	public ParcelFileDescriptor openRemoteFile(String name) throws FileNotFoundException {
		return ParcelFileDescriptor.open(new File(getFiles(), name), ParcelFileDescriptor.MODE_READ_ONLY);
	}
}
