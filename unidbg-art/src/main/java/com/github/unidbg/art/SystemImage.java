package com.github.unidbg.art;

import com.github.unidbg.firmware.FileStorage;
import com.github.unidbg.firmware.UnpackedDirectory;
import com.github.unidbg.firmware.Storage;
import com.github.unidbg.firmware.ZipArchive;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Properties;

/**
 * The systems that unidbg was tested with, whose runtime of Java and classes run the code of an app.
 * <p>They are too large for unidbg to have them: they come from the image that Google offers for the emulator of the Android SDK, under
 * <a href="https://developer.android.com/studio/terms">its terms</a>.
 */
public enum SystemImage {

    /**
     * Of its package 444 MB are downloaded, which need 1.4 GB on the disk until they are unpacked.
     */
    ANDROID_16("16", "BE2A.250530.026.D1", "https://dl.google.com/android/repository/sys-img/android/arm64-v8a-36_r02.zip");

    static final String DIRECTORY = "arm64-v8a/"; // of the package
    static final String PROPERTIES = "system/build.prop";

    private final String version;
    private final String build;
    private final String url;
    private final UnpackedDirectory directory;

    SystemImage(String version, String build, String url) {
        this.version = version;
        this.build = build;
        this.url = url;
        this.directory = new UnpackedDirectory("firmware/Android_" + version + "_" + build, toString(), SystemFiles.describe(),
                (storage, directory, image, action) -> SystemFiles.unpack(new ZipArchive(storage), directory, image));
    }

    @Override
    public String toString() {
        return "Android " + version + " (" + build + ")";
    }

    private static SystemImage identify(File file) {
        try {
            byte[] content;
            if (file.isDirectory()) {
                content = Files.readAllBytes(new File(file, PROPERTIES).toPath());
            } else {
                try (Storage storage = new FileStorage(file)) {
                    content = new ZipArchive(storage).read(DIRECTORY + "build.prop");
                }
            }
            Properties properties = new Properties();
            properties.load(new ByteArrayInputStream(content));
            return find(properties.getProperty("ro.build.version.release"), properties.getProperty("ro.build.id"), file);
        } catch (IOException e) {
            throw new UncheckedIOException("Read the version of the system image " + file, e);
        }
    }

    private static SystemImage find(String version, String build, File file) {
        for (SystemImage image : values()) {
            if (image.version.equals(version) && image.build.equals(build)) {
                return image;
            }
        }
        throw new IllegalArgumentException(file + " is Android " + version + " (" + build + "), and unidbg was only tested with " + Arrays.toString(values()));
    }

    /**
     * @return the directory with the files, which are downloaded from Google when they are not there yet
     */
    public File getFiles() {
        return directory.download(url);
    }

    /**
     * @param file the package of the Android SDK, a ZIP file, or a directory that has the files of a system already
     * @return the directory with the files, which are unpacked when they are not there yet
     */
    public static File getFiles(File file) {
        SystemImage image = identify(file);
        return file.isDirectory() ? file.getAbsoluteFile() : image.directory.unpack(file);
    }

}
