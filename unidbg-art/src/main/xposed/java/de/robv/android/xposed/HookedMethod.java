package de.robv.android.xposed;

import java.lang.invoke.MethodType;
import java.lang.reflect.Array;
import java.lang.reflect.Executable;
import java.lang.reflect.Field;
import java.lang.reflect.Member;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;

import de.robv.android.xposed.XposedBridge.CopyOnWriteSortedSet;

/**
 * A method that calls its callbacks instead of its code. This is what the native part of Xposed has
 * on a device, which is for up to Android 8: it is not from there.
 */
final class HookedMethod {
	final Member method;
	final Method original; // runs the code, also that of a constructor
	final CopyOnWriteSortedSet<XC_MethodHook> callbacks = new CopyOnWriteSortedSet<>();
	private final Class<?> returnType;
	private final String types; // one character for the result and for each parameter, L for all objects

	HookedMethod(Member method) {
		Executable executable = (Executable) method;
		this.method = method;
		this.original = toMethod(executable);
		this.returnType = method instanceof Method ? ((Method) method).getReturnType() : void.class;
		StringBuilder types = new StringBuilder().append(getType(returnType));
		for (Class<?> parameterType : executable.getParameterTypes())
			types.append(getType(parameterType));
		this.types = types.toString();
		install(executable, createFunction(this.types, Modifier.isStatic(method.getModifiers())), original);
	}

	private static char getType(Class<?> type) {
		return type.isPrimitive() ? MethodType.methodType(type).toMethodDescriptorString().charAt(2) : 'L';
	}

	/**
	 * Unlike the object for a constructor, that for a method can call it with an object that exists.
	 *
	 * @return a new object, which does not check whether the caller may call the method
	 */
	static Method toMethod(Executable executable) {
		try {
			Method method = Object.class.getDeclaredMethod("hashCode"); // any will do, this is a new object
			Field artMethod = Executable.class.getDeclaredField("artMethod");
			artMethod.setAccessible(true);
			artMethod.setLong(method, artMethod.getLong(executable));
			method.setAccessible(true);
			return method;
		} catch (ReflectiveOperationException e) {
			throw new IllegalStateException(e);
		}
	}

	/**
	 * @return the address of a function for a native method, which runs {@link #call}
	 */
	private native long createFunction(String types, boolean isStatic);

	/**
	 * The host does this: it moves the code of a method to another one and lets the function run.
	 */
	private static native void install(Executable method, long function, Method original);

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
		Object result = XposedBridge.handleHookedMethod(this, thisObject, args);
		if (!returnType.isPrimitive())
			return returnType.cast(result);
		if (returnType != void.class)
			values[args.length] = toBits(returnType, result);
		return null;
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
