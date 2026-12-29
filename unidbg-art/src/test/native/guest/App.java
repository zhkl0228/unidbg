package com.example;

import android.app.Application;
import android.content.Context;

/** The class that the manifest names. */
public class App extends Application {

    private String state = "new";

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        state += ", attached";
    }

    @Override
    public void onCreate() {
        super.onCreate();
        state += ", created";
    }

}
