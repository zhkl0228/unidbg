package com.github.unidbg.linux;

import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.file.SimpleFileIO;
import org.junit.Test;

import java.io.File;
import java.io.IOException;

/**
 * Libraries in namespaces of the linker. The functions are in src/test/native/android/namespaces.c.
 */
public class NamespacesTest extends NativeLibraryTest {

    private static final String PLUGINS = "/data/local/plugins/";

    public NamespacesTest() {
        super("namespaces");
    }

    @Override
    protected FileResult<AndroidFileIO> resolve(String path, int oflags) {
        if (!path.startsWith(PLUGINS)) {
            return null;
        }
        String name = path.equals(PLUGINS + "two/libpart.so") ? "libpart_two.so" : path.substring(path.lastIndexOf('/') + 1);
        File file = new File("src/test/native/android/libs/arm64-v8a", name);
        return file.isFile() && !path.startsWith(PLUGINS + "none/") ? FileResult.success(new SimpleFileIO(oflags, file, path)) : null;
    }

    @Test
    public void separate() throws IOException {
        checkAndroid16(111111, "separate");
    }

    @Test
    public void links() throws IOException {
        checkAndroid16(11111, "links");
    }

    @Test
    public void paths() throws IOException {
        checkAndroid16(1111, "paths");
    }

    @Test
    public void missing() throws IOException {
        checkAndroid16(11111, "missing");
    }

}
