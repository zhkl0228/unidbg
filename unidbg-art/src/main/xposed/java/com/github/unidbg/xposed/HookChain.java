package com.github.unidbg.xposed;

import java.lang.reflect.Executable;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import de.robv.android.xposed.XposedBridge;
import io.github.libxposed.api.XposedInterface.Chain;

/**
 * The hooks from one on, for a call. After the last one come those of the API of XposedBridge, and then
 * the code of the method.
 */
final class HookChain implements Chain {
	private final HookedMethod hooked;
	private final Hook[] hooks;
	private final int next;
	private final Object thisObject;
	private final Object[] args;

	// Of the last time that this went on
	private boolean proceeded;
	private Object result;
	private Throwable throwable; // null when there is a result

	HookChain(HookedMethod hooked, Hook[] hooks, int next, Object thisObject, Object[] args) {
		this.hooked = hooked;
		this.hooks = hooks;
		this.next = next;
		this.thisObject = thisObject;
		this.args = args.clone(); // a callback of XposedBridge can change its own
	}

	@Override
	public Executable getExecutable() {
		return hooked.method;
	}

	@Override
	public Object getThisObject() {
		return thisObject;
	}

	@Override
	public List<Object> getArgs() {
		return Collections.unmodifiableList(Arrays.asList(args));
	}

	@Override
	public Object getArg(int index) {
		return args[index];
	}

	@Override
	public Object proceed() throws Throwable {
		return proceedWith(thisObject, args);
	}

	@Override
	public Object proceed(Object[] args) throws Throwable {
		return proceedWith(thisObject, args);
	}

	@Override
	public Object proceedWith(Object thisObject) throws Throwable {
		return proceedWith(thisObject, args);
	}

	@Override
	public Object proceedWith(Object thisObject, Object[] args) throws Throwable {
		proceeded = true;
		throwable = null;
		try {
			Object result = next == hooks.length ? XposedBridge.handleHookedMethod(hooked, thisObject, args.clone())
					: hooks[next].run(new HookChain(hooked, hooks, next + 1, thisObject, args));
			this.result = hooked.hasResult() ? result : null;
			return this.result;
		} catch (Throwable t) {
			throwable = t;
			throw t;
		}
	}

	boolean hasThrown(Throwable t) {
		return throwable == t;
	}

	/**
	 * @return the result as if there was no hook before this
	 */
	Object getOutcome() throws Throwable {
		if (!proceeded)
			return proceed();
		if (throwable != null)
			throw throwable;
		return result;
	}
}
