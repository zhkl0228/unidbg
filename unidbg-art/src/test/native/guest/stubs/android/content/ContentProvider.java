package android.content;

import android.database.Cursor;
import android.net.Uri;

public abstract class ContentProvider {
    public final Context getContext() {
        throw new AssertionError("Only to compile against");
    }

    public abstract boolean onCreate();

    public abstract String getType(Uri uri);

    public abstract Cursor query(Uri uri, String[] projection, String selection, String[] arguments, String order);

    public abstract Uri insert(Uri uri, ContentValues values);

    public abstract int delete(Uri uri, String selection, String[] arguments);

    public abstract int update(Uri uri, ContentValues values, String selection, String[] arguments);
}
