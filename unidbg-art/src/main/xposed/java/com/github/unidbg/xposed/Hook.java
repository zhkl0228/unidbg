package com.github.unidbg.xposed;

import android.util.Log;

import java.lang.reflect.Constructor;
import java.lang.reflect.Executable;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

import io.github.libxposed.api.XposedInterface;
import io.github.libxposed.api.XposedInterface.ExceptionMode;
import io.github.libxposed.api.XposedInterface.HookBuilder;
import io.github.libxposed.api.XposedInterface.HookHandle;
import io.github.libxposed.api.XposedInterface.Hooker;

/**
 * What a module has set for a method.
 */
final class Hook implements HookHandle {
	private final HookedMethod hooked;
	private final ModuleContext module;
	private final Hooker hooker;
	final int priority;
	private final ExceptionMode mode;
	private final String id; // null for none

	private Hook(HookedMethod hooked, ModuleContext module, Hooker hooker, int priority, ExceptionMode mode, String id) {
		this.hooked = hooked;
		this.module = module;
		this.hooker = hooker;
		this.priority = priority;
		this.mode = mode;
		this.id = id;
	}

	/**
	 * @param chain what comes after this hook
	 */
	Object run(HookChain chain) throws Throwable {
		try {
			return hooker.intercept(chain);
		} catch (Throwable t) {
			if (mode == ExceptionMode.PASSTHROUGH || chain.hasThrown(t))
				throw t;
			module.log(Log.ERROR, null, "The hook " + hooker.getClass().getName() + " of " + hooked.method + " has failed", t);
			return chain.getOutcome();
		}
	}

	boolean hasSameId(Hook other) {
		return id != null && id.equals(other.id) && module == other.module;
	}

	@Override
	public Executable getExecutable() {
		return hooked.method;
	}

	@Override
	public void unhook() {
		hooked.remove(this);
	}

	@Override
	public String getId() {
		return id;
	}

	@Override
	public HookHandle replaceHook(Hooker hooker) {
		Hook replacement = new Hook(hooked, module, hooker, priority, mode, id);
		hooked.replace(this, replacement);
		return replacement;
	}

	static final class Builder implements HookBuilder {
		private final ModuleContext module;
		private final Executable origin;
		private int priority = XposedInterface.PRIORITY_DEFAULT;
		private ExceptionMode mode = ExceptionMode.DEFAULT;
		private String id;

		Builder(ModuleContext module, Executable origin) {
			this.module = module;
			this.origin = origin;
		}

		@Override
		public HookBuilder setPriority(int priority) {
			this.priority = priority;
			return this;
		}

		@Override
		public HookBuilder setExceptionMode(ExceptionMode mode) {
			this.mode = mode;
			return this;
		}

		@Override
		public HookBuilder setId(String id) {
			this.id = id;
			return this;
		}

		@Override
		public HookHandle intercept(Hooker hooker) {
			Class<?> type = origin.getDeclaringClass();
			if (Modifier.isAbstract(origin.getModifiers()))
				throw new IllegalArgumentException("Has no code to hook: " + origin);
			if (type.getClassLoader() == Hook.class.getClassLoader()
					|| type == Method.class && origin.getName().equals("invoke")
					|| type == Constructor.class && origin.getName().equals("newInstance"))
				throw new IllegalArgumentException("Runs the hooks itself: " + origin);
			Hook hook = new Hook(HookedMethod.hook(origin), module, hooker, priority, module.resolve(mode), id);
			hook.hooked.add(hook);
			return hook;
		}
	}
}
