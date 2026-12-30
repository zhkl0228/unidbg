package com.github.unidbg.ios;

import com.dd.plist.NSDictionary;
import com.dd.plist.PropertyListParser;
import com.sun.jna.Platform;
import org.apache.commons.io.FileUtils;
import org.apache.commons.io.FilenameUtils;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.Arrays;
import java.util.List;

/**
 * The macOS that this runs on, whose libraries and files a program of macOS gets in the place of a firmware's.
 */
final class HostSystem {

    /**
     * The directory with its files.
     */
    static final File ROOT = new File("/");

    private static final String CRYPTEX = "/System/Volumes/Preboot/Cryptexes/OS/";
    static final String SHARED_CACHE = CRYPTEX + "System/Library/dyld/dyld_shared_cache_arm64e";

    static final Sysctls SYSCTLS = new HostSysctls();

    private static final int FIRST_VERSION = 26; // where the numbers of iOS and macOS began to agree

    static boolean isSupported(SystemVersion version) {
        return version.major >= FIRST_VERSION;
    }

    /**
     * @return whether there is a macOS here whose libraries a program can have
     */
    static boolean isUsable() {
        try {
            return Platform.isMac() && Platform.isARM() && isSupported(new SystemVersion(SharedCacheLoader.readSystemVersion(ROOT)));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static final List<String> DIRECTORIES = Arrays.asList("/System/", "/usr/", "/bin/", "/sbin/");
    /** These have what belongs to the user of the Mac, or to other systems. */
    private static final List<String> OTHERS = Arrays.asList("/System/Volumes/", "/usr/local/");

    /**
     * @return null when it is no file that comes with macOS, whether there is one or not
     */
    static File findFile(String path) {
        String file = FilenameUtils.normalize(path, true); // where a link leads does not matter then
        boolean system = file.startsWith(CRYPTEX) || DIRECTORIES.stream().anyMatch(file::startsWith) && OTHERS.stream().noneMatch(file::startsWith);
        return system ? new File(file) : null;
    }

    private static final String CONTENTS = "/Contents/";
    static final String EXECUTABLES = CONTENTS + "MacOS/";

    /**
     * @return the bundle of an app, null for a program that has none
     */
    static String getApp(String program) {
        int end = program.lastIndexOf(EXECUTABLES);
        return end == -1 ? null : program.substring(0, end);
    }

    /**
     * @param app the directory of its bundle
     */
    static File findExecutable(File app) {
        try {
            NSDictionary info = (NSDictionary) PropertyListParser.parse(new File(app, CONTENTS + "Info.plist"));
            return new File(app, EXECUTABLES + info.get("CFBundleExecutable"));
        } catch (Exception e) {
            throw new IllegalArgumentException("No app of macOS: " + app, e);
        }
    }

    /**
     * @param directory for the home directory of a user, or for the container that a program in a sandbox has in its place
     */
    static void createHome(File directory) throws IOException {
        for (String name : new String[]{"Documents", "Library/Application Support", "Library/Caches", "Library/Preferences"}) {
            FileUtils.forceMkdir(new File(directory, name));
        }
    }

    private HostSystem() {
    }

}
