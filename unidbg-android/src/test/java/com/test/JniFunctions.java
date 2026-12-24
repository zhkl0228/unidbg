package com.test;

import com.github.unidbg.linux.android.dvm.jni.ProxyDvmException;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;

import static org.junit.Assert.assertArrayEquals;

/** The class of the native methods in src/test/native/android/jni_functions.c, when native code calls Java classes of the host. */
@SuppressWarnings("unused")
public class JniFunctions {

    public static final Object[] ARGS = {
            0x11223344, 0x1122334455667788L, 1.5f, -2.25, true, (byte) -3, '\u4e2d', (short) -4, "string", -5L, 0.5f,
            1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 0x55667788, 0x99aabbccddeeffL
    };

    private static int count;

    private String value;

    public JniFunctions() {
    }

    public JniFunctions(int i, double d, String string) {
        assertArrayEquals(new Object[]{5, -0.5}, new Object[]{i, d});
        this.value = string;
    }

    public String value() {
        return value;
    }

    private static void check(Object... args) {
        assertArrayEquals(ARGS, args);
    }

    private boolean fieldBoolean;
    private static boolean staticFieldBoolean;
    private byte fieldByte;
    private static byte staticFieldByte;
    private char fieldChar;
    private static char staticFieldChar;
    private short fieldShort;
    private static short staticFieldShort;
    private int fieldInt;
    private static int staticFieldInt;
    private long fieldLong;
    private static long staticFieldLong;
    private float fieldFloat;
    private static float staticFieldFloat;
    private double fieldDouble;
    private static double staticFieldDouble;
    private String fieldObject;
    private static String staticFieldObject;

    public boolean callBoolean(int i, long l, float f, double d, boolean z, byte b, char c, short s, String string, long l2, float f2,
                               double d1, double d2, double d3, double d4, double d5, double d6, double d7, double d8, int i2, long l3) {
        check(i, l, f, d, z, b, c, s, string, l2, f2, d1, d2, d3, d4, d5, d6, d7, d8, i2, l3);
        return true;
    }

    public static boolean callStaticBoolean(int i, long l, float f, double d, boolean z, byte b, char c, short s, String string, long l2, float f2,
                                            double d1, double d2, double d3, double d4, double d5, double d6, double d7, double d8, int i2, long l3) {
        check(i, l, f, d, z, b, c, s, string, l2, f2, d1, d2, d3, d4, d5, d6, d7, d8, i2, l3);
        return true;
    }

    public byte callByte(int i, long l, float f, double d, boolean z, byte b, char c, short s, String string, long l2, float f2,
                         double d1, double d2, double d3, double d4, double d5, double d6, double d7, double d8, int i2, long l3) {
        check(i, l, f, d, z, b, c, s, string, l2, f2, d1, d2, d3, d4, d5, d6, d7, d8, i2, l3);
        return -7;
    }

    public static byte callStaticByte(int i, long l, float f, double d, boolean z, byte b, char c, short s, String string, long l2, float f2,
                                      double d1, double d2, double d3, double d4, double d5, double d6, double d7, double d8, int i2, long l3) {
        check(i, l, f, d, z, b, c, s, string, l2, f2, d1, d2, d3, d4, d5, d6, d7, d8, i2, l3);
        return -7;
    }

    public char callChar(int i, long l, float f, double d, boolean z, byte b, char c, short s, String string, long l2, float f2,
                         double d1, double d2, double d3, double d4, double d5, double d6, double d7, double d8, int i2, long l3) {
        check(i, l, f, d, z, b, c, s, string, l2, f2, d1, d2, d3, d4, d5, d6, d7, d8, i2, l3);
        return '\u6587';
    }

    public static char callStaticChar(int i, long l, float f, double d, boolean z, byte b, char c, short s, String string, long l2, float f2,
                                      double d1, double d2, double d3, double d4, double d5, double d6, double d7, double d8, int i2, long l3) {
        check(i, l, f, d, z, b, c, s, string, l2, f2, d1, d2, d3, d4, d5, d6, d7, d8, i2, l3);
        return '\u6587';
    }

    public short callShort(int i, long l, float f, double d, boolean z, byte b, char c, short s, String string, long l2, float f2,
                           double d1, double d2, double d3, double d4, double d5, double d6, double d7, double d8, int i2, long l3) {
        check(i, l, f, d, z, b, c, s, string, l2, f2, d1, d2, d3, d4, d5, d6, d7, d8, i2, l3);
        return -300;
    }

    public static short callStaticShort(int i, long l, float f, double d, boolean z, byte b, char c, short s, String string, long l2, float f2,
                                        double d1, double d2, double d3, double d4, double d5, double d6, double d7, double d8, int i2, long l3) {
        check(i, l, f, d, z, b, c, s, string, l2, f2, d1, d2, d3, d4, d5, d6, d7, d8, i2, l3);
        return -300;
    }

    public int callInt(int i, long l, float f, double d, boolean z, byte b, char c, short s, String string, long l2, float f2,
                       double d1, double d2, double d3, double d4, double d5, double d6, double d7, double d8, int i2, long l3) {
        check(i, l, f, d, z, b, c, s, string, l2, f2, d1, d2, d3, d4, d5, d6, d7, d8, i2, l3);
        return -70000;
    }

    public static int callStaticInt(int i, long l, float f, double d, boolean z, byte b, char c, short s, String string, long l2, float f2,
                                    double d1, double d2, double d3, double d4, double d5, double d6, double d7, double d8, int i2, long l3) {
        check(i, l, f, d, z, b, c, s, string, l2, f2, d1, d2, d3, d4, d5, d6, d7, d8, i2, l3);
        return -70000;
    }

    public long callLong(int i, long l, float f, double d, boolean z, byte b, char c, short s, String string, long l2, float f2,
                         double d1, double d2, double d3, double d4, double d5, double d6, double d7, double d8, int i2, long l3) {
        check(i, l, f, d, z, b, c, s, string, l2, f2, d1, d2, d3, d4, d5, d6, d7, d8, i2, l3);
        return 0x923456789abcdef0L;
    }

    public static long callStaticLong(int i, long l, float f, double d, boolean z, byte b, char c, short s, String string, long l2, float f2,
                                      double d1, double d2, double d3, double d4, double d5, double d6, double d7, double d8, int i2, long l3) {
        check(i, l, f, d, z, b, c, s, string, l2, f2, d1, d2, d3, d4, d5, d6, d7, d8, i2, l3);
        return 0x923456789abcdef0L;
    }

    public float callFloat(int i, long l, float f, double d, boolean z, byte b, char c, short s, String string, long l2, float f2,
                           double d1, double d2, double d3, double d4, double d5, double d6, double d7, double d8, int i2, long l3) {
        check(i, l, f, d, z, b, c, s, string, l2, f2, d1, d2, d3, d4, d5, d6, d7, d8, i2, l3);
        return 3.25f;
    }

    public static float callStaticFloat(int i, long l, float f, double d, boolean z, byte b, char c, short s, String string, long l2, float f2,
                                        double d1, double d2, double d3, double d4, double d5, double d6, double d7, double d8, int i2, long l3) {
        check(i, l, f, d, z, b, c, s, string, l2, f2, d1, d2, d3, d4, d5, d6, d7, d8, i2, l3);
        return 3.25f;
    }

    public double callDouble(int i, long l, float f, double d, boolean z, byte b, char c, short s, String string, long l2, float f2,
                             double d1, double d2, double d3, double d4, double d5, double d6, double d7, double d8, int i2, long l3) {
        check(i, l, f, d, z, b, c, s, string, l2, f2, d1, d2, d3, d4, d5, d6, d7, d8, i2, l3);
        return -1234.5678;
    }

    public static double callStaticDouble(int i, long l, float f, double d, boolean z, byte b, char c, short s, String string, long l2, float f2,
                                          double d1, double d2, double d3, double d4, double d5, double d6, double d7, double d8, int i2, long l3) {
        check(i, l, f, d, z, b, c, s, string, l2, f2, d1, d2, d3, d4, d5, d6, d7, d8, i2, l3);
        return -1234.5678;
    }

    public String callObject(long l, float f, String string) {
        assertArrayEquals(new Object[]{-1L, 1.5f}, new Object[]{l, f});
        return string;
    }

    public void callVoid(int i, double d, String string) {
        assertArrayEquals(new Object[]{5, -0.5}, new Object[]{i, d});
        count++;
    }

    public static String callStaticObject(long l, float f, String string) {
        assertArrayEquals(new Object[]{-1L, 1.5f}, new Object[]{l, f});
        return string;
    }

    public static void callStaticVoid(int i, double d, String string) {
        assertArrayEquals(new Object[]{5, -0.5}, new Object[]{i, d});
        count++;
    }

    public static Method getMethod() throws NoSuchMethodException {
        return JniFunctions.class.getDeclaredMethod("value");
    }

    public static Constructor<?> getConstructor() throws NoSuchMethodException {
        return JniFunctions.class.getConstructor(int.class, double.class, String.class);
    }

    public static Field getField() throws NoSuchFieldException {
        return JniFunctions.class.getDeclaredField("count");
    }

    public static Method getParseInt() throws NoSuchMethodException {
        return Integer.class.getMethod("parseInt", String.class);
    }

    public static Constructor<?> getIntegerConstructor() throws NoSuchMethodException {
        return Integer.class.getConstructor(int.class);
    }

    public static Field getMaxValue() throws NoSuchFieldException {
        return Integer.class.getField("MAX_VALUE");
    }

    /** A native method sees an exception of this kind that Java code throws, the others are an error of the test. */
    public static class Failure extends ProxyDvmException {
    }

    public String fail() {
        throw new Failure();
    }

    public static int failStatic() {
        throw new Failure();
    }

    /** Start over, the fields are static ones too. */
    public static void reset() throws IllegalAccessException {
        count = 0;
        staticFieldObject = null;
        for (Field field : JniFunctions.class.getDeclaredFields()) {
            if (field.getName().startsWith("staticField") && field.getType().isPrimitive()) {
                field.set(null, java.lang.reflect.Array.get(java.lang.reflect.Array.newInstance(field.getType(), 1), 0));
            }
        }
    }

}
