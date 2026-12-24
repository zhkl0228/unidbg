package com.github.unidbg.linux.android.dvm.apk;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class ApkFactory {

    private static final Logger log = LoggerFactory.getLogger(ApkFactory.class);

    public static Apk createApk(File file) {
        return file.isDirectory() ? new ApkDir(file) : new ApkFile(file);
    }

    /**
     * The APKs next to this one that are installed together with it, whatever their names are: as Android wants it,
     * those with the same package and version. This includes the APK itself.
     */
    public static List<Apk> findSplits(Apk apk) {
        PackageId id = PackageId.read(apk);
        if (id == null) {
            return Collections.emptyList();
        }

        List<Path> files = new ArrayList<>();
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(apk.getParentFile().toPath(), "*.apk")) {
            stream.forEach(files::add);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        Collections.sort(files);

        List<Apk> splits = new ArrayList<>();
        for (Path file : files) {
            Apk split = createApk(file.toFile());
            try {
                PackageId splitId = PackageId.read(split);
                if (splitId != null && id.isSameApp(splitId)) {
                    splits.add(split);
                }
            } catch (RuntimeException e) { // may be any file that happens to be there
                log.warn("Cannot read {}, so it is not taken for a split of {}", file, id.packageName, e);
            }
        }
        return splits;
    }

}
