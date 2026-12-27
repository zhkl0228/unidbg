package com.github.unidbg;

import java.io.File;

/**
 * What unidbg keeps between runs, for all harnesses: <code>~/.unidbg</code>, or the directory that the system property
 * <code>unidbg.home</code> names.
 */
public final class UnidbgHome {

    private UnidbgHome() {
    }

    public static File getDirectory() {
        String home = System.getProperty("unidbg.home");
        return home == null ? new File(System.getProperty("user.home"), ".unidbg") : new File(home);
    }

}
