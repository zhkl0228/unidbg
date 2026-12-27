package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.file.SimpleFileIO;
import com.sun.jna.Platform;
import org.junit.Test;

import java.io.File;
import java.io.IOException;

import static org.junit.Assume.assumeFalse;

/**
 * Libraries that native code loads from files of its own. The functions are in src/test/native/android/dynamic_libraries.c.
 */
public class DynamicLibrariesTest extends NativeLibraryTest {

    private static final String PLUGINS = "/data/local/plugins/";

    private String abi;

    public DynamicLibrariesTest() {
        super("dynamic_libraries");
    }

    @Override
    protected void configure(AndroidEmulator emulator) {
        abi = emulator.is64Bit() ? "arm64-v8a" : "armeabi-v7a";
    }

    @Override
    protected FileResult<AndroidFileIO> resolve(String path, int oflags) {
        return path.startsWith(PLUGINS) ? FileResult.success(new SimpleFileIO(oflags,
                new File("src/test/native/android/libs/" + abi, path.substring(PLUGINS.length())), path)) : null;
    }

    @Test
    public void byPath() throws IOException {
        assumeFalse("It takes a privilege to make a symbolic link there", Platform.isWindows());
        checkSinceAndroid6(111111, "by_path");
    }

    @Test
    public void twoFiles() throws IOException {
        checkSinceAndroid6(111111, "two_files");
    }

    @Test
    public void fromMemory() throws IOException {
        check(111, "from_memory");
    }

    @Test
    public void unload() throws IOException {
        checkSinceAndroid6(11111, "unload");
    }

    @Test
    public void errors() throws IOException {
        check(111111, "errors");
    }

    @Test
    public void flags() throws IOException {
        checkSinceAndroid6(11111, "flags");
    }

    @Test
    public void symbols() throws IOException {
        checkSinceAndroid6(111, "symbols");
    }

    @Test
    public void systemLibraries() throws IOException {
        check(1111, "system_libraries");
    }

    @Test
    public void iterate() throws IOException {
        checkSinceAndroid6(111, "iterate");
        checkSinceAndroid6(111, "iterate_and_keep");
    }

    @Test
    public void iterateMore() throws IOException {
        checkAndroid16(111, "iterate_more");
    }

    @Test
    public void initArguments() throws IOException {
        checkAndroid16(11, "init_arguments");
    }

    @Test
    public void extended() throws IOException {
        checkSinceAndroid6(1111111, "extended");
    }

}
