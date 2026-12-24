package com.github.unidbg.utils;

import com.sun.jna.Platform;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.net.URL;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * Each JVM unpacks keystone and capstone to a DLL of its own in the directory of JNA. Windows does not let it delete a
 * DLL that is loaded, and JNA only deletes those it has unpacked for itself later: these would stay for good.
 */
public final class LeftoverLibraries {

    private static final Logger log = LoggerFactory.getLogger(LeftoverLibraries.class);

    private static final long MIN_AGE = TimeUnit.MINUTES.toMillis(5); // another JVM may be about to load a new one

    private LeftoverLibraries() {
    }

    /**
     * Deletes the DLLs former JVMs left behind. Those that are still in use stay, since they cannot be deleted.
     */
    public static void delete() {
        if (!Platform.isWindows() || !Platform.isIntel()) {
            return; // deleted when the JVM exits, and there are no DLLs for other processors
        }
        File dir = getJnaDir();
        File[] files = dir.listFiles((parent, name) -> name.startsWith("jna") && name.endsWith(".dll"));
        if (files == null) {
            return; // nothing was unpacked yet
        }
        Set<Long> sizes = new HashSet<>();
        sizes.add(getSize("keystone.dll"));
        sizes.add(getSize("capstone.dll"));
        int count = 0;
        for (File file : files) { // the directory is that of all programs with JNA: only touch the libraries of unidbg
            if (sizes.contains(file.length()) && System.currentTimeMillis() - file.lastModified() > MIN_AGE && file.delete()) {
                count++;
            }
        }
        log.debug("Deleted {} leftover libraries from {}", count, dir);
    }

    /** As Native.getTempDir has it on Windows. */
    private static File getJnaDir() {
        String dir = System.getProperty("jna.tmpdir");
        return dir != null ? new File(dir) : new File(System.getProperty("java.io.tmpdir"), "jna-" + System.getProperty("user.name").hashCode());
    }

    private static long getSize(String library) {
        URL url = Objects.requireNonNull(LeftoverLibraries.class.getClassLoader().getResource(Platform.RESOURCE_PREFIX + "/" + library), library);
        try {
            return url.openConnection().getContentLengthLong();
        } catch (IOException e) {
            throw new IllegalStateException(library, e);
        }
    }

}
