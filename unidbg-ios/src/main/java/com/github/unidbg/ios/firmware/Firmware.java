package com.github.unidbg.ios.firmware;

import com.dd.plist.NSDictionary;
import com.github.unidbg.UnidbgHome;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URL;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;

/**
 * The systems that unidbg was tested with, whose libraries can take the place of those of iOS 7.1.
 * <p>They belong to Apple, so unidbg does not have them: they come from the firmware that Apple offers for the device.
 */
public enum Firmware {

    /**
     * Of its IPSW 2.4 GB are downloaded, as the image of the system is compressed in it. That takes 4.8 GB on the disk until it is
     * unpacked, and 1.1 GB are kept.
     */
    IOS_10_3_3("10.3.3", "14G60", "iPhone6,2",
            "https://secure-appldnld.apple.com/ios10.3.3/091-23133-20170719-CA8E78E6-6977-11E7-968B-2B9100BA0AE3/iPhone_4.0_64bit_10.3.3_14G60_Restore.ipsw"),

    /**
     * Of its IPSW 0.7 GB are downloaded, and 1.5 GB are kept.
     */
    IOS_11_4_1("11.4.1", "15G77", "iPhone6,2",
            "https://updates.cdn-apple.com/2018/ios/091-74856-20180709-813FF9AE-7C1C-11E8-8A6E-A95B544C24EB/iPhone_4.0_64bit_11.4.1_15G77_Restore.ipsw"),

    /**
     * The last system of the iPhone 5s. Of its IPSW 0.8 GB are downloaded, and 1.7 GB are kept.
     */
    IOS_12_5_8("12.5.8", "16H88", "iPhone6,2",
            "https://updates.cdn-apple.com/2026WinterFCS/fullrestores/047-28551/FB7714DB-6E9C-4750-8012-082B09341569/iPhone_4.0_64bit_12.5.8_16H88_Restore.ipsw");

    private static final String SYSTEM_VERSION = "System/Library/CoreServices/SystemVersion.plist";

    /**
     * What the emulator reads: the libraries, which all are in the first one, and their resources. A link on the way to a file is
     * followed, as Windows has none for everybody.
     */
    private static final String[] PATHS = {
            "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64",
            SYSTEM_VERSION,
            "System/Library/CoreServices/MobileCoreTypes.bundle",
            "System/Library/Frameworks",
            "System/Library/Security",
            "System/Library/SystemConfiguration",
            "etc",
            "usr/share",
    };

    private static final String TIME_ZONES = "usr/share/zoneinfo.default";

    /**
     * Where a device looks for the time zones: an update of them would be there.
     */
    private static final String[] TIME_ZONE_PATHS = {"usr/share/zoneinfo", "var/db/timezone/zoneinfo"};

    private final String version;
    private final String build;
    private final String device;
    private final String url;

    Firmware(String version, String build, String device, String url) {
        this.version = version;
        this.build = build;
        this.device = device;
        this.url = url;
    }

    @Override
    public String toString() {
        return "iOS " + version + " (" + build + ")";
    }

    private static Firmware identify(File file) {
        try {
            if (file.isDirectory()) {
                NSDictionary system = (NSDictionary) Ipsw.parse(Files.readAllBytes(new File(file, SYSTEM_VERSION).toPath()));
                return find(system.get("ProductVersion").toString(), system.get("ProductBuildVersion").toString(), file);
            }
            try (Storage storage = new FileStorage(file)) {
                Ipsw ipsw = new Ipsw(storage);
                return find(ipsw.getVersion(), ipsw.getBuild(), file);
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Read the version of the firmware " + file, e);
        }
    }

    private static Firmware find(String version, String build, File file) {
        for (Firmware firmware : values()) {
            if (firmware.version.equals(version) && firmware.build.equals(build)) {
                return firmware;
            }
        }
        throw new IllegalArgumentException(file + " is iOS " + version + " (" + build + "), and unidbg was only tested with " + Arrays.toString(values()));
    }

    /**
     * Below <code>~/.unidbg/firmware</code>, see {@link UnidbgHome}.
     */
    private File getDirectory() {
        return new File(UnidbgHome.getDirectory(), "firmware/" + device + "_" + version + "_" + build);
    }

    /**
     * @return the directory with the files, which are downloaded from Apple when they are not there yet
     */
    public File getFiles() {
        File directory = getDirectory();
        if (!directory.exists()) {
            unpack(directory, () -> new HttpStorage(new URL(url)), "Downloading");
        }
        return directory;
    }

    /**
     * @param file an IPSW, or a directory that has the files of a system already
     * @return the directory with the files, which are unpacked when they are not there yet
     */
    public static File getFiles(File file) {
        Firmware firmware = identify(file);
        if (file.isDirectory()) {
            return file.getAbsoluteFile();
        }
        File directory = firmware.getDirectory();
        if (!directory.exists()) {
            firmware.unpack(directory, () -> new FileStorage(file), "Unpacking");
        }
        return directory;
    }

    private interface Source {
        Storage open() throws IOException;
    }

    /**
     * Another process may do the same at the time, so the second one waits. What an attempt before has left is used.
     */
    private synchronized void unpack(File directory, Source source, String action) {
        try {
            Files.createDirectories(directory.getParentFile().toPath());
            Path lockFile = new File(directory.getPath() + ".lock").toPath();
            try (FileChannel channel = FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE); FileLock ignored = lock(channel, directory)) {
                if (directory.exists()) {
                    return;
                }
                Progress.print(action + " " + this + " to " + directory + ", which is only done once");
                Path part = new File(directory.getPath() + ".part").toPath();
                File image = new File(directory.getPath() + ".dmg");
                try (Storage storage = source.open(); Storage system = new Ipsw(storage).openSystem(image)) {
                    Progress.print("Read the list of files of " + storage);
                    copy(new ApfsVolume(new DiskImage(system)), part, image.exists() ? "Unpacking" : action);
                }
                Files.move(part, directory.toPath());
                Files.deleteIfExists(image.toPath());
            }
        } catch (IOException e) {
            throw new UncheckedIOException(action + " " + this + " to " + directory + " failed: the next attempt goes on from there", e);
        }
    }

    private static FileLock lock(FileChannel channel, File directory) throws IOException {
        FileLock lock = channel.tryLock();
        if (lock == null) {
            Progress.print("Wait for another process, which makes " + directory);
            lock = channel.lock();
        }
        return lock;
    }

    private static final class FileCopy {
        private final ApfsVolume.Inode file;
        private final Path target;
        private final long size;
        private final long start; // what an attempt before has written
        private final long position;
        private FileCopy(ApfsVolume volume, ApfsVolume.Inode file, Path target) throws IOException {
            this.file = file;
            this.target = target;
            this.size = volume.getSize(file);
            this.start = Files.exists(target) && !file.isCompressed() ? Files.size(target) : 0;
            this.position = volume.plan(file, start);
        }
    }

    private static void copy(ApfsVolume volume, Path directory, String action) throws IOException {
        List<FileCopy> files = new ArrayList<>();
        for (String path : PATHS) {
            addFiles(volume, path, directory.resolve(path), files);
        }
        for (String path : TIME_ZONE_PATHS) {
            addFiles(volume, TIME_ZONES, directory.resolve(path), files);
        }
        files.sort(Comparator.comparingLong(file -> file.position));
        long size = files.stream().mapToLong(file -> file.size - file.start).sum();
        long total = volume.getPlannedSize();
        Progress progress = new Progress(action, total);
        for (FileCopy file : files) {
            Files.createDirectories(file.target.getParent());
            try (FileChannel channel = FileChannel.open(file.target, StandardOpenOption.CREATE, StandardOpenOption.WRITE)) {
                channel.position(file.start);
                volume.write(file.file, file.start, Channels.newOutputStream(channel), () -> progress.show(total - volume.getPlannedSize()));
            }
        }
        progress.finish(files.size() + " files with " + Progress.toMegabytes(size) + " are unpacked");
    }

    private static void addFiles(ApfsVolume volume, String path, Path target, List<FileCopy> files) throws IOException {
        ApfsVolume.Inode file = volume.find(path);
        if (file == null) {
            return; // a link to a library, which is in the cache
        }
        if (!file.isDirectory()) {
            if (!Files.exists(target) || Files.size(target) != volume.getSize(file)) {
                files.add(new FileCopy(volume, file, target));
            }
            return;
        }
        for (String name : volume.list(file)) {
            addFiles(volume, path + "/" + name, target.resolve(name), files);
        }
    }

}
