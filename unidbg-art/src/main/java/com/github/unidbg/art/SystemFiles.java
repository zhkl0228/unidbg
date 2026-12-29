package com.github.unidbg.art;

import com.github.unidbg.firmware.Progress;
import com.github.unidbg.firmware.Storage;
import com.github.unidbg.firmware.ZipArchive;

import java.io.File;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Unpacks what the emulator reads of a system: the libraries, the classes, and what these read. There are no links among the files, as
 * Windows has none for everybody: what one names is there twice.
 */
final class SystemFiles {

    private static final String MODULES = "system/apex";

    private static final String[] PATHS = {
            SystemImage.PROPERTIES,
            "system/etc",
            "system/fonts",
            "system/framework",
            "system/lib64",
            "system/usr",
    };

    /**
     * What none of the code of an app needs.
     */
    private static final List<String> EXCLUDED = Arrays.asList(
            "app", // in a module
            "bin",
            "lost+found",
            "oat", // compiled code of the system server
            "priv-app"
    );

    private static final int BLOCK_SIZE = 1 << 20;

    private final Path directory;
    private final Map<Path, String> links = new LinkedHashMap<>();
    private final Progress progress;
    private long done;
    private int count;

    private SystemFiles(Path directory, long total) {
        this.directory = directory;
        this.progress = new Progress("Unpacking", total);
    }

    /**
     * @return what tells whether files that were unpacked before are those of today
     */
    static String describe() {
        return String.join("\n", PATHS) + "\n" + MODULES + "\nwithout " + EXCLUDED;
    }

    static void unpack(ZipArchive archive, Path directory, File image) throws IOException {
        try (Storage disk = archive.openUnpacked(archive.find(SystemImage.DIRECTORY + "system.img"), image)) {
            Storage partition = new EmulatorDisk(disk).openPartition("system");
            partition.prepare(partition.getLength()); // it is the first one, so the rest is not downloaded
            Ext4Volume volume = new Ext4Volume(partition);
            Map<String, Ext4Volume.Inode> modules = volume.list(volume.find(MODULES));
            long total = 0;
            for (Ext4Volume.Inode module : modules.values()) {
                total += module.getSize();
            }
            for (String path : PATHS) {
                total += getSize(volume, volume.find(path));
            }
            SystemFiles files = new SystemFiles(directory, total);
            for (Ext4Volume.Inode inode : modules.values()) { // first, as links of the system name directories of them, which may have links too
                SystemModule module = new SystemModule(volume.open(inode));
                files.copy(module.getFiles(), module.getFiles().getRoot(), directory.resolve("apex").resolve(module.getName()), false);
                files.addDone(inode.getSize());
            }
            for (String path : PATHS) {
                files.copy(volume, volume.find(path), directory.resolve(path), true);
            }
            files.copyLinks();
            files.progress.finish(files.count + " files are unpacked");
        }
    }

    private void addDone(long size) {
        done += size;
        progress.show(done);
    }

    private static Map<String, Ext4Volume.Inode> list(Ext4Volume volume, Ext4Volume.Inode directory) throws IOException {
        Map<String, Ext4Volume.Inode> files = volume.list(directory);
        files.keySet().removeAll(EXCLUDED);
        return files;
    }

    private static long getSize(Ext4Volume volume, Ext4Volume.Inode file) throws IOException {
        if (!file.isDirectory()) {
            return file.getSize();
        }
        long size = 0;
        for (Ext4Volume.Inode each : list(volume, file).values()) {
            size += getSize(volume, each);
        }
        return size;
    }

    /**
     * @param counted whether its size is one of those that are shown
     */
    private void copy(Ext4Volume volume, Ext4Volume.Inode file, Path target, boolean counted) throws IOException {
        if (file.isDirectory()) {
            Files.createDirectories(target);
            for (Map.Entry<String, Ext4Volume.Inode> entry : list(volume, file).entrySet()) {
                copy(volume, entry.getValue(), target.resolve(entry.getKey()), counted);
            }
        } else if (file.isLink()) {
            links.put(target, volume.readLink(file));
        } else {
            Files.createDirectories(target.getParent());
            Storage content = volume.open(file);
            try (OutputStream out = Files.newOutputStream(target)) {
                for (long position = 0; position < content.getLength(); position += BLOCK_SIZE) {
                    out.write(content.read(position, (int) Math.min(BLOCK_SIZE, content.getLength() - position)).array());
                }
            }
            count++;
            if (counted) {
                addDone(file.getSize());
            }
        }
    }

    private void copyLinks() throws IOException {
        for (Map.Entry<Path, String> link : links.entrySet()) {
            String target = link.getValue();
            Path source = target.startsWith("/") ? directory.resolve(target.substring(1)) : link.getKey().resolveSibling(target);
            if (Files.exists(source, LinkOption.NOFOLLOW_LINKS)) { // else it is something that is left out
                copy(source, link.getKey());
            }
        }
    }

    private void copy(Path source, Path target) throws IOException {
        List<Path> files;
        try (Stream<Path> stream = Files.walk(source)) {
            files = stream.collect(Collectors.toList());
        }
        for (Path file : files) {
            Path copied = target.resolve(source.relativize(file).toString());
            if (Files.isDirectory(file)) {
                Files.createDirectories(copied);
            } else {
                Files.copy(file, copied, StandardCopyOption.REPLACE_EXISTING);
                count++;
            }
        }
    }

}
