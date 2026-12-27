/**
 * org.json as Android has it, which native code uses by JNI. The library of the same name for Java is another one: it has
 * other methods, and the names in an object come in another order.
 * <p>
 * These are the files in <code>json/src/main/java/org/json</code> of <code>platform/libcore</code>, tag
 * <code>android-16.0.0_r1</code> (Apache License 2.0), without the annotations and in this package, so that they do not get in
 * the way of a library that a harness has. Android has kept the order of the names since version 5: before that it was the one
 * of its HashMap.
 */
package com.github.unidbg.linux.android.json;
