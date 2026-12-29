package android.content.res;

import java.io.IOException;
import java.io.InputStream;

public class AssetManager {
    public native int addAssetPath(String path);
    public native InputStream open(String fileName) throws IOException;
}
