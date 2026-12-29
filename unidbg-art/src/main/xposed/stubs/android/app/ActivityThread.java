package android.app;

public class ActivityThread {
    public static native ActivityThread currentActivityThread();
    public static native Application currentApplication();
    public static native String currentPackageName();
}
