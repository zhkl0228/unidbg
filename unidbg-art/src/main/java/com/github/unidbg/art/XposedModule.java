package com.github.unidbg.art;

import com.github.unidbg.linux.android.dvm.apk.Apk;
import com.github.unidbg.linux.android.dvm.apk.ApkFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Properties;

/**
 * What the APK of a module has for Xposed.
 */
final class XposedModule {

    private static final Logger log = LoggerFactory.getLogger(XposedModule.class);

    private static final int FIRST_API = 101; // of LSPosed, XposedBridge has those up to 90

    private static final String DIRECTORY = "META-INF/xposed/";

    final Apk apk;
    final String[] classNames; // that it starts with
    final int targetApi; // the version of the API of LSPosed that it is made for, 0 when it has that of XposedBridge
    final boolean passthrough; // whether what its hooks throw comes to the callers of the methods

    private XposedModule(Apk apk, byte[] classNames, int targetApi, boolean passthrough) {
        this.apk = apk;
        this.classNames = Arrays.stream(new String(classNames, StandardCharsets.UTF_8).split("\n"))
                .map(String::trim).filter(line -> !line.isEmpty() && !line.startsWith("#")).toArray(String[]::new);
        this.targetApi = targetApi;
        this.passthrough = passthrough;
    }

    /**
     * As LSPosed, which takes one with both APIs for its own.
     */
    static XposedModule read(File file) {
        Apk apk = ApkFactory.createApk(file);
        byte[] settings = apk.getFileData(DIRECTORY + "module.prop");
        if (settings != null) {
            Properties properties = new Properties();
            try {
                properties.load(new ByteArrayInputStream(settings));
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            int targetApi = Integer.parseInt(properties.getProperty("targetApiVersion"));
            if (targetApi >= FIRST_API) {
                byte[] libraries = apk.getFileData(DIRECTORY + "native_init.list");
                if (libraries != null) {
                    log.warn("Nobody calls native_init of the libraries of {}, so they cannot hook native code: {}", file, new String(libraries, StandardCharsets.UTF_8).trim());
                }
                return new XposedModule(apk, apk.getFileData(DIRECTORY + "java_init.list"), targetApi, isPassthrough(properties.getProperty("exceptionMode", "protective")));
            }
        }
        byte[] classNames = apk.openAsset("xposed_init");
        if (classNames == null) {
            throw new UnsupportedOperationException("No module for Xposed, as it has neither assets/xposed_init nor META-INF/xposed/module.prop for version " + FIRST_API + " or later: " + file);
        }
        return new XposedModule(apk, classNames, 0, false);
    }

    private static boolean isPassthrough(String exceptionMode) {
        switch (exceptionMode) {
            case "protective":
                return false;
            case "passthrough":
                return true;
            default:
                throw new IllegalArgumentException("Unknown exceptionMode of a module for Xposed: " + exceptionMode);
        }
    }

}
