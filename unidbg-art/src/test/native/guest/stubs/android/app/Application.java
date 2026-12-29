package android.app;

import android.content.Context;

public class Application extends Context {
    protected void attachBaseContext(Context base) {
        throw new AssertionError("Only to compile against");
    }

    public void onCreate() {
    }
}
