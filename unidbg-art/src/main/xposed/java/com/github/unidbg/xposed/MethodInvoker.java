package com.github.unidbg.xposed;

import java.lang.reflect.Executable;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.Arrays;

import io.github.libxposed.api.XposedInterface.Invoker;

/**
 * Calls a method with all of its hooks, some of them or none.
 */
abstract class MethodInvoker<T extends Invoker<T, U>, U extends Executable> implements Invoker<T, U> {
	final U executable;
	private Type type = Type.Chain.FULL;

	MethodInvoker(U executable) {
		this.executable = executable;
	}

	@Override
	@SuppressWarnings("unchecked")
	public final T setType(Type type) {
		this.type = type;
		return (T) this;
	}

	@Override
	public final Object invokeSpecial(Object thisObject, Object... args) throws InvocationTargetException, IllegalAccessException {
		return run(executable, thisObject, args);
	}

	final Object run(Executable target, Object thisObject, Object[] args) throws InvocationTargetException, IllegalAccessException {
		HookedMethod hooked = HookedMethod.find(target);
		if (hooked == null || !(type instanceof Type.Chain chain))
			return HookedMethod.getOriginal(target).invoke(thisObject, args);
		try {
			return hooked.run(chain.maxPriority(), thisObject, args);
		} catch (Throwable t) {
			throw new InvocationTargetException(t);
		}
	}

	static final class OfMethod extends MethodInvoker<OfMethod, Method> {
		OfMethod(Method method) {
			super(method);
		}

		/**
		 * As {@link Method#invoke}, which runs the method that overrides this one.
		 */
		@Override
		public Object invoke(Object thisObject, Object... args) throws InvocationTargetException, IllegalAccessException {
			boolean direct = (executable.getModifiers() & (Modifier.STATIC | Modifier.PRIVATE | Modifier.FINAL)) != 0;
			return run(direct ? executable : findOverride(thisObject.getClass()), thisObject, args);
		}

		/**
		 * @param type that of the object
		 */
		private Method findOverride(Class<?> type) {
			Class<?> declaring = executable.getDeclaringClass();
			for (Class<?> each = type; each != null && each != declaring; each = each.getSuperclass()) {
				for (Method method : each.getDeclaredMethods()) {
					if (isOverride(method))
						return method;
				}
			}
			try {
				return declaring.isInterface() ? type.getMethod(executable.getName(), executable.getParameterTypes()) : executable;
			} catch (NoSuchMethodException e) {
				throw new IllegalArgumentException(type + " does not implement " + executable, e);
			}
		}

		/**
		 * @param method that of a class below the one of this method
		 */
		private boolean isOverride(Method method) {
			Class<?> declaring = executable.getDeclaringClass(), type = method.getDeclaringClass();
			return method.getName().equals(executable.getName()) && method.getReturnType() == executable.getReturnType()
					&& Arrays.equals(method.getParameterTypes(), executable.getParameterTypes())
					&& (method.getModifiers() & (Modifier.STATIC | Modifier.PRIVATE)) == 0
					&& ((executable.getModifiers() & (Modifier.PUBLIC | Modifier.PROTECTED)) != 0
					|| type.getClassLoader() == declaring.getClassLoader() && type.getPackageName().equals(declaring.getPackageName()));
		}
	}
}
