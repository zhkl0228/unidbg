package com.github.unidbg.xposed;

import android.app.AppComponentFactory;
import android.content.pm.ApplicationInfo;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import dalvik.system.PathClassLoader;
import io.github.libxposed.api.XposedInterface;
import io.github.libxposed.api.XposedInterface.ExceptionMode;
import io.github.libxposed.api.XposedModule;
import io.github.libxposed.api.XposedModuleInterface.ModuleLoadedParam;
import io.github.libxposed.api.XposedModuleInterface.PackageLoadedParam;
import io.github.libxposed.api.XposedModuleInterface.PackageReadyParam;

/**
 * A module for the API of LSPosed in the process of an app. The host calls the methods in the order of a
 * device, and gets what the module throws then, which a device only logs.
 */
final class LoadedModule {
	private final List<XposedModule> entries = new CopyOnWriteArrayList<>();

	/**
	 * @param classNames  what META-INF/xposed/java_init.list has
	 * @param targetApi   the version that the module is made for
	 * @param passthrough whether hooks may throw exceptions of their own unless they say otherwise
	 */
	LoadedModule(ApplicationInfo info, String[] classNames, int targetApi, boolean passthrough, String processName) throws ReflectiveOperationException {
		ModuleContext context = new ModuleContext(info, passthrough ? ExceptionMode.PASSTHROUGH : ExceptionMode.PROTECTIVE);
		ClassLoader framework = LoadedModule.class.getClassLoader();
		ClassLoader parent = targetApi < XposedInterface.API_102 ? framework : new WithoutLegacyApi(framework);
		ClassLoader classLoader = new PathClassLoader(info.sourceDir, info.nativeLibraryDir, parent);
		for (String className : classNames) {
			XposedModule entry = (XposedModule) classLoader.loadClass(className).getDeclaredConstructor().newInstance();
			entry.attachFramework(context, () -> entries.remove(entry));
			entries.add(entry);
		}
		ModuleLoadedParam param = new ModuleLoadedParam() {
			@Override
			public boolean isSystemServer() {
				return false;
			}

			@Override
			public String getProcessName() {
				return processName;
			}
		};
		entries.forEach(entry -> entry.onModuleLoaded(param));
	}

	private static final class WithoutLegacyApi extends ClassLoader {
		WithoutLegacyApi(ClassLoader framework) {
			super(framework);
		}

		@Override
		protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
			if (name.startsWith("de.robv.android.xposed."))
				throw new ClassNotFoundException(name + " is not for a module that targets version 102");
			return super.loadClass(name, resolve);
		}
	}

	private static class LoadedPackage implements PackageLoadedParam {
		private final ApplicationInfo info;
		private final ClassLoader defaultClassLoader;

		LoadedPackage(ApplicationInfo info, ClassLoader defaultClassLoader) {
			this.info = info;
			this.defaultClassLoader = defaultClassLoader;
		}

		@Override
		public String getPackageName() {
			return info.packageName;
		}

		@Override
		public ApplicationInfo getApplicationInfo() {
			return info;
		}

		@Override
		public boolean isFirstPackage() {
			return true;
		}

		@Override
		public ClassLoader getDefaultClassLoader() {
			return defaultClassLoader;
		}
	}

	/**
	 * To be called before the code of the app runs.
	 */
	void packageLoaded(ApplicationInfo info, ClassLoader defaultClassLoader) {
		PackageLoadedParam param = new LoadedPackage(info, defaultClassLoader);
		entries.forEach(entry -> entry.onPackageLoaded(param));
	}

	private static final class ReadyPackage extends LoadedPackage implements PackageReadyParam {
		private final AppComponentFactory factory;
		private final ClassLoader classLoader;

		ReadyPackage(ApplicationInfo info, ClassLoader defaultClassLoader, AppComponentFactory factory, ClassLoader classLoader) {
			super(info, defaultClassLoader);
			this.factory = factory;
			this.classLoader = classLoader;
		}

		@Override
		public ClassLoader getClassLoader() {
			return classLoader;
		}

		@Override
		public AppComponentFactory getAppComponentFactory() {
			return factory;
		}
	}

	/**
	 * @param classLoader what the factory has made of the first one
	 */
	void packageReady(ApplicationInfo info, ClassLoader defaultClassLoader, AppComponentFactory factory, ClassLoader classLoader) {
		PackageReadyParam param = new ReadyPackage(info, defaultClassLoader, factory, classLoader);
		entries.forEach(entry -> entry.onPackageReady(param));
	}
}
