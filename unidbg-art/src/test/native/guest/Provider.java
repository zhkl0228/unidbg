package com.example;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;

/** Content providers, which tell the App that they start. */
public abstract class Provider extends ContentProvider {

    @Override
    public boolean onCreate() {
        ((App) getContext()).state += ", " + getClass().getSimpleName();
        return true;
    }

    @Override
    public String getType(Uri uri) {
        return null;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] arguments, String order) {
        return null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        return null;
    }

    /** @return the length of its name, to tell which one it is */
    @Override
    public int delete(Uri uri, String selection, String[] arguments) {
        return getClass().getSimpleName().length();
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] arguments) {
        return 0;
    }

    public static class First extends Provider {
    }

    public static class Second extends Provider {
        static boolean fails;

        @Override
        public boolean onCreate() {
            if (fails) {
                throw new IllegalStateException("as the test wants");
            }
            return super.onCreate();
        }
    }

    public static class Remote extends Provider {
    }

    public static class Disabled extends Provider {
    }

}
