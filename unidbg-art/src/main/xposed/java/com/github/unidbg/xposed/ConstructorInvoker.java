package com.github.unidbg.xposed;

import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;

import io.github.libxposed.api.XposedInterface.CtorInvoker;

final class ConstructorInvoker<T> extends MethodInvoker<CtorInvoker<T>, Constructor<T>> implements CtorInvoker<T> {
	ConstructorInvoker(Constructor<T> constructor) {
		super(constructor);
	}

	@Override
	public Object invoke(Object thisObject, Object... args) throws InvocationTargetException, IllegalAccessException {
		return run(executable, thisObject, args);
	}

	@Override
	public T newInstance(Object... args) throws InvocationTargetException, IllegalAccessException, InstantiationException {
		return newInstanceSpecial(executable.getDeclaringClass(), args);
	}

	@Override
	public <U> U newInstanceSpecial(Class<U> subClass, Object... args) throws InvocationTargetException, IllegalAccessException, InstantiationException {
		U object = subClass.cast(allocate(subClass));
		run(executable, object, args);
		return object;
	}

	/**
	 * @return an object without having called a constructor
	 */
	private static native Object allocate(Class<?> type) throws InstantiationException;
}
