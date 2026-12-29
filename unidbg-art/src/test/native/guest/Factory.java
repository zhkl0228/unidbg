package com.example;

import android.app.AppComponentFactory;
import android.content.pm.ApplicationInfo;

/** What runs first of the app, and has it use another class loader. */
public class Factory extends AppComponentFactory {

    @Override
    public ClassLoader instantiateClassLoader(ClassLoader classLoader, ApplicationInfo info) {
        return new Loader(classLoader);
    }

    private static class Loader extends ClassLoader {

        Loader(ClassLoader parent) {
            super(parent);
        }

    }

}
