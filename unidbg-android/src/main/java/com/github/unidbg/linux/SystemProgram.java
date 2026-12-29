package com.github.unidbg.linux;

import com.github.unidbg.linux.android.URLibraryFile;

/**
 * A program that every process of Android 16 has, although unidbg does what it is there for. Both are, like the libraries of
 * sdk36, from the image of the emulator in the Android SDK (arm64-v8a-36_r02, build BE2A.250530.026.D1): app_process64 from the
 * system partition, linker64 from the module com.android.runtime.apex on it.
 */
final class SystemProgram extends URLibraryFile {

    /**
     * A link to the file in the module of the system that brings the linker. The linker calls itself by the link, and the
     * kernel by the file.
     */
    static final String LINKER_LINK = "/system/bin/linker64", LINKER_FILE = "/apex/com.android.runtime/bin/linker64";

    static final SystemProgram LINKER = new SystemProgram("linker64", LINKER_LINK, LINKER_FILE);

    /**
     * What an app is forked from.
     */
    static final SystemProgram APP_PROCESS = new SystemProgram("app_process64", "/system/bin/app_process64", "/system/bin/app_process64");

    private final String path;
    private final String file;

    private SystemProgram(String name, String path, String file) {
        super(SystemProgram.class.getResource("/android/sdk" + BionicLinker.SDK + file), name, BionicLinker.SDK, true);
        this.path = path;
        this.file = file;
    }

    @Override
    public String getPath() {
        return path;
    }

    @Override
    public String getMapRegionName() {
        return file;
    }

}
