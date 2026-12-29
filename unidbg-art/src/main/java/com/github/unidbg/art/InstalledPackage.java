package com.github.unidbg.art;

import java.util.List;

/**
 * Where the guest has an app, or a file with classes that is none.
 */
final class InstalledPackage {

    static final String STORAGE = "/storage/emulated/0"; // that all apps share

    final String name; // null for a file that is no app
    final List<String> files; // with the classes, the APK of the app itself first
    final String libraries; // the directory with them
    final int targetSdk; // the version of Android that it is made for

    InstalledPackage(String name, List<String> files, String libraries, int targetSdk) {
        this.name = name;
        this.files = files;
        this.libraries = libraries;
        this.targetSdk = targetSdk;
    }

    String getClassPath() {
        return String.join(":", files);
    }

    /**
     * @return the directory with the APKs
     */
    String getDirectory() {
        String file = files.get(0);
        return file.substring(0, file.lastIndexOf('/'));
    }

    String getDataDirectory() {
        return "/data/user/0/" + name;
    }

}
