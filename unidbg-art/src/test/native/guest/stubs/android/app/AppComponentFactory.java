package android.app;

import android.content.pm.ApplicationInfo;

public class AppComponentFactory {
    public ClassLoader instantiateClassLoader(ClassLoader classLoader, ApplicationInfo info) {
        throw new AssertionError("Only to compile against");
    }
}
