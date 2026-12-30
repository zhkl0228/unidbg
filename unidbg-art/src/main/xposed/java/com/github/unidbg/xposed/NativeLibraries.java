package com.github.unidbg.xposed;

/**
 * The libraries of modules that hook native code. The host calls the methods.
 */
final class NativeLibraries {
	private NativeLibraries() {
	}

	/**
	 * @param hook the function DobbyHook
	 * @return the function that the linker is to call for each library that it has opened
	 */
	static native long start(long hook);

	/**
	 * @param name what the path of the library ends with
	 */
	static native void add(String name);
}
