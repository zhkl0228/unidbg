package android.os;

public class SELinux {
    public static native boolean isSELinuxEnabled();
    public static native boolean isSELinuxEnforced();
    public static native String getContext();
}
