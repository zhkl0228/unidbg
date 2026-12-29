package com.github.unidbg.linux.android.dvm;

import com.github.unidbg.Emulator;
import com.github.unidbg.linux.android.dvm.apk.Apk;
import com.github.unidbg.spi.LibraryFile;

import java.nio.ByteBuffer;

class ApkLibraryFile implements LibraryFile {

    private final InstalledApp app;
    private final Apk apk;
    private final String soName;
    private final byte[] soData;

    ApkLibraryFile(InstalledApp app, Apk apk, String soName, byte[] soData) {
        this.app = app;
        this.apk = apk;
        this.soName = soName;
        this.soData = soData;
    }

    @Override
    public long getFileSize() {
        return soData.length;
    }

    @Override
    public String getName() {
        return soName;
    }

    @Override
    public String getMapRegionName() {
        return getPath();
    }

    @Override
    public LibraryFile resolveLibrary(Emulator<?> emulator, String soName) {
        byte[] libData = app.loadLibraryData(apk, soName);
        if (libData == null) { // The app may have it in another of its APKs
            return app.findLibrary(soName);
        }
        return new ApkLibraryFile(app, apk, soName, libData);
    }

    @Override
    public ByteBuffer mapBuffer() {
        return ByteBuffer.wrap(soData);
    }

    @Override
    public String getPath() {
        return app.getLibraryDirectory() + "/" + soName;
    }
}
