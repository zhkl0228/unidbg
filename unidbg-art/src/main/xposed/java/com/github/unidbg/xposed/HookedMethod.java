package com.github.unidbg.xposed;

import java.lang.invoke.MethodType;
import java.lang.reflect.Array;
import java.lang.reflect.Executable;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge.CopyOnWriteSortedSet;

/**
 * A method that calls its hooks instead of its code: those of the API of LSPosed around those of the
 * API of XposedBridge. This is what the native part of Xposed has on a device.
 */
public final class HookedMethod {
	private static final Map<Executable, HookedMethod> METHODS = new HashMap<>();
	private static final Map<Executable, Method> ORIGINALS = new HashMap<>();

	public final Executable method;
	public final Method original; // runs the code, also that of a constructor
	public final CopyOnWriteSortedSet<XC_MethodHook> callbacks = new CopyOnWriteSortedSet<>();
	private volatile Hook[] hooks = {}; // in the order in which they run
	private final Class<?> returnType;
	private final String types; // one character for the result and for each parameter, L for all objects

	private HookedMethod(Executable method) {
		this.method = method;
		this.original = getOriginal(method);
		this.returnType = method instanceof Method ? ((Method) method).getReturnType() : void.class;
		StringBuilder types = new StringBuilder().append(getType(returnType));
		for (Class<?> parameterType : method.getParameterTypes())
			types.append(getType(parameterType));
		this.types = types.toString();
		setFunction(method, createFunction(this.types, Modifier.isStatic(method.getModifiers())));
	}

	public static synchronized HookedMethod hook(Executable method) {
		return METHODS.computeIfAbsent(method, HookedMethod::new);
	}

	/**
	 * @return null for a method that has never had a hook
	 */
	public static synchronized HookedMethod find(Executable method) {
		return METHODS.get(method);
	}

	/**
	 * @return runs the code that the method has without hooks, and not that of a method which overrides it
	 */
	static synchronized Method getOriginal(Executable method) {
		return ORIGINALS.computeIfAbsent(method, key -> {
			Method original = toMethod(key);
			copy(key, original);
			return original;
		});
	}

	/**
	 * @param added comes after those with the same priority, or instead of that with its id
	 */
	synchronized void add(Hook added) {
		List<Hook> changed = new ArrayList<>(Arrays.asList(hooks));
		changed.removeIf(added::hasSameId);
		changed.add(added);
		changed.sort(Comparator.comparingInt((Hook hook) -> hook.priority).reversed());
		hooks = changed.toArray(new Hook[0]);
	}

	synchronized void remove(Hook removed) {
		hooks = Arrays.stream(hooks).filter(hook -> hook != removed).toArray(Hook[]::new);
	}

	synchronized void replace(Hook replaced, Hook replacement) {
		int index = Arrays.asList(hooks).indexOf(replaced);
		if (index == -1)
			throw new IllegalStateException("The method does not have this hook any more: " + method);
		Hook[] changed = hooks.clone();
		changed[index] = replacement;
		hooks = changed;
	}

	private static char getType(Class<?> type) {
		return type.isPrimitive() ? MethodType.methodType(type).toMethodDescriptorString().charAt(2) : 'L';
	}

	/**
	 * Unlike the object for a constructor, that for a method can call it with an object that exists.
	 *
	 * @return a new object, which does not check whether the caller may call the method
	 */
	public static Method toMethod(Executable executable) {
		try {
			return toMethod(getField("artMethod").getLong(executable));
		} catch (ReflectiveOperationException e) {
			throw new IllegalStateException(e);
		}
	}

	private static Method toMethod(long artMethod) throws ReflectiveOperationException {
		Method method = Object.class.getDeclaredMethod("hashCode"); // any will do, this is a new object
		getField("artMethod").setLong(method, artMethod);
		method.setAccessible(true);
		return method;
	}

	private static Field getField(String name) throws ReflectiveOperationException {
		Field field = Executable.class.getDeclaredField(name);
		field.setAccessible(true);
		return field;
	}

	/**
	 * @return what reflection does not have
	 */
	static Method getInitializer(Class<?> type) {
		long artMethod = findInitializer(type);
		if (artMethod == 0)
			throw new IllegalArgumentException("Has no static initializer: " + type);
		try {
			Method initializer = toMethod(artMethod);
			getField("declaringClass").set(initializer, type);
			getField("declaringClassOfOverriddenMethod").set(initializer, type);
			getField("accessFlags").setInt(initializer, Modifier.STATIC);
			return initializer;
		} catch (ReflectiveOperationException e) {
			throw new IllegalStateException(e);
		}
	}

	/**
	 * @return the address of a function for a native method, which runs {@link #call}
	 */
	private native long createFunction(String types, boolean isStatic);

	// The host has the code of the following ones

	private static native void setFunction(Executable method, long function);

	/**
	 * Lets another object have a copy of the method.
	 */
	private static native void copy(Executable method, Method original);

	/**
	 * Has the interpreter run a method from now on, which calls those that compiled code has inlined.
	 *
	 * @return false for one without code of its own
	 */
	static native boolean deoptimize(Executable method);

	/**
	 * @return 0 for a class without one
	 */
	private static native long findInitializer(Class<?> type);

	/**
	 * @param args   has the objects, but not yet the other arguments
	 * @param values the bits of those, and room for these of the result after them
	 * @return the result when it is an object
	 */
	@SuppressWarnings("unused") // by the function
	private Object call(Object thisObject, Object[] args, long[] values) throws Throwable {
		for (int i = 0; i < args.length; i++) {
			char type = types.charAt(i + 1);
			if (type != 'L')
				args[i] = fromBits(type, values[i]);
		}
		Object result = run(Integer.MAX_VALUE, thisObject, args);
		if (!returnType.isPrimitive())
			return returnType.cast(result);
		if (returnType != void.class)
			values[args.length] = toBits(returnType, result);
		return null;
	}

	/**
	 * @param maxPriority that of the first hooks to run
	 */
	Object run(int maxPriority, Object thisObject, Object[] args) throws Throwable {
		Hook[] running = Arrays.stream(hooks).filter(hook -> hook.priority <= maxPriority).toArray(Hook[]::new);
		return new HookChain(this, running, 0, thisObject, args).proceed();
	}

	boolean hasResult() {
		return returnType != void.class;
	}

	private static Object fromBits(char type, long bits) {
		switch (type) {
			case 'Z':
				return (byte) bits != 0;
			case 'B':
				return (byte) bits;
			case 'C':
				return (char) bits;
			case 'S':
				return (short) bits;
			case 'I':
				return (int) bits;
			case 'J':
				return bits;
			case 'F':
				return Float.intBitsToFloat((int) bits);
			case 'D':
				return Double.longBitsToDouble(bits);
			default:
				throw new IllegalArgumentException("Unknown type: " + type);
		}
	}

	/**
	 * @param value also of a type that widens to the other one, as for a call by reflection
	 */
	private static long toBits(Class<?> type, Object value) {
		Object converted = Array.newInstance(type, 1);
		Array.set(converted, 0, value);
		if (type == boolean.class)
			return Array.getBoolean(converted, 0) ? 1 : 0;
		if (type == float.class)
			return Float.floatToRawIntBits(Array.getFloat(converted, 0));
		if (type == double.class)
			return Double.doubleToRawLongBits(Array.getDouble(converted, 0));
		return Array.getLong(converted, 0);
	}
}
