package com.example;

import java.util.Arrays;
import java.util.function.Supplier;

/** What ArtAppTest runs in the guest. */
public class Guest {

    static {
        System.loadLibrary("guest");
    }

    public static int count = 1;
    public String text;
    private long number = 5;

    public Guest(String text) {
        this.text = text;
    }

    public String join(int number, String... others) {
        return text + number + String.join("", others) + this.number;
    }

    /** Calls code of the APK, the runtime calls it back. */
    public static native String describe(String text, int[] numbers);

    /** @return what the libcrypto.so of the APK has, and not that of the system */
    public static native int answer();

    /** @return the bits of the libraries that native code may load: libandroid.so, that of the APK by its path, libart.so, and the same with its path */
    public static native int accessible(String directory);

    /** @return whether symbols are found without a library: malloc, one of the APK, and one that only a library of the system needs */
    public static native int defaults();

    static String back(int length) {
        return "back " + length;
    }

    /** @return the numbers sorted, as the argument is afterwards */
    public static int[] sort(int[] numbers) {
        Arrays.sort(numbers);
        return numbers;
    }

    public static void fail(String message) {
        throw new IllegalStateException(message, new RuntimeException("cause"));
    }

    /** @return the length of null, which a fault of the memory finds out */
    public static int length(String text) {
        try {
            return text.length();
        } catch (NullPointerException e) {
            return -1;
        }
    }

    public static String inThread(String text) throws InterruptedException {
        String[] result = new String[1];
        Supplier<String> supplier = () -> text + " in " + Thread.currentThread().getName();
        Thread thread = new Thread(() -> result[0] = supplier.get(), "second");
        thread.start();
        thread.join();
        return result[0];
    }

    /** Its arguments are in the registers of both kinds and on the stack. */
    private double mix(boolean z, byte b, char c, short s, int i, long j, String text, int[] numbers, float f0, double d1, float f2, float f3,
                       float f4, float f5, float f6, float f7, double d8, char last) {
        return z ? numbers.length + d8 : 0;
    }

    public String callMix() {
        int[] numbers = {1, 2};
        double result = mix(true, (byte) -2, '\u1234', (short) -4, -5, Long.MIN_VALUE + 6, "seven", numbers, 1.5f, -2.5, 3, 4, 5, 6, 7, 8, 9.25, 'z');
        return result + " " + Arrays.toString(numbers);
    }

    static String check(String text) {
        return "checked " + text;
    }

    /** @return the result, or what the call throws */
    public static String callCheck(String text) {
        try {
            return check(text);
        } catch (RuntimeException e) {
            return "caught " + e.getMessage();
        }
    }

    public static String checkInThread(String text) throws InterruptedException {
        String[] result = new String[1];
        Thread thread = new Thread(() -> result[0] = check(text), "checker");
        thread.start();
        thread.join();
        return result[0];
    }

    /** Small enough for the compiler to put it into the method that calls it. */
    static int add(int hash, int number) {
        return hash * 31 + number;
    }

    /** @return the hash of the numbers below the count, which takes so many calls that the runtime compiles it */
    public static int hash(int count) {
        int hash = 0;
        for (int i = 0; i < count; i++) {
            hash = add(hash, i);
        }
        return hash;
    }

    /** Comes behind what is garbage by the time it is loaded. */
    public static class Late {

        /** @return the name of the class of the text, once the garbage collector has moved this class, and where that is from */
        public static String collect(String text) {
            Runtime.getRuntime().gc(); // System.gc() alone does nothing
            return text.getClass().getSimpleName() + " " + text + " " + new Throwable().getStackTrace()[0];
        }

    }

    /** Something else has to use it before it is initialized. */
    public static class Initialized {

        private static int number = 1;

        static {
            number *= 7;
        }

        public static int getNumber() {
            return number;
        }

    }

    public static void main(String... args) {
        System.out.println(String.join(" ", args));
        count = args.length;
    }

}
