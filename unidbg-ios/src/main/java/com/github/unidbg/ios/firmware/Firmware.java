package com.github.unidbg.ios.firmware;

import com.dd.plist.NSDictionary;
import com.github.unidbg.UnidbgHome;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URL;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;

/**
 * The systems that unidbg was tested with, whose libraries can take the place of those of iOS 7.1.
 * <p>They belong to Apple, so unidbg does not have them: they come from the firmware that Apple offers for the device.
 */
public enum Firmware {

    /**
     * The system whose libraries unidbg has a part of, here with all of them, and with its own Objective-C runtime. Of the package
     * that a device takes for an update 0.4 GB are downloaded, and 1 GB is kept.
     */
    IOS_7_1_2("7.1.2", "11D257", "iPhone6,2",
            "https://secure-appldnld.apple.com/iOS7.1/031-5044.20140630.FhwIU/com_apple_MobileAsset_SoftwareUpdate/38e8a0a16a35012113e75081634542b51e8e61db.zip"),

    /**
     * Of its package 1.3 GB are downloaded, which need that much on the disk until they are unpacked, and 1.2 GB are kept.
     */
    IOS_8_4_1("8.4.1", "12H321", "iPhone6,2",
            "https://secure-appldnld.apple.com/ios8.4.1/031-31060-20150812-907F8D84-3D00-11E5-871A-012E3A53DB92/com_apple_MobileAsset_SoftwareUpdate/aa22c984dfe66e24bfdafc6ac3a058f5591bf3af.zip"),

    /**
     * As much as of {@link #IOS_8_4_1}.
     */
    IOS_9_3_5("9.3.5", "13G36", "iPhone6,2",
            "https://secure-appldnld.apple.com/iOS9.3.5/031-73177-20160825-DD4A042E-671A-11E6-9A94-6D4134D2D062/com_apple_MobileAsset_SoftwareUpdate/40d9f73f480b6756c26561c808910a3e51fa5e13.zip"),

    /**
     * Of its IPSW 2.4 GB are downloaded, as the image of the system is compressed in it. That takes 4.8 GB on the disk until it is
     * unpacked, and 1.4 GB are kept.
     */
    IOS_10_3_3("10.3.3", "14G60", "iPhone6,2",
            "https://secure-appldnld.apple.com/ios10.3.3/091-23133-20170719-CA8E78E6-6977-11E7-968B-2B9100BA0AE3/iPhone_4.0_64bit_10.3.3_14G60_Restore.ipsw"),

    /**
     * Of its IPSW 0.9 GB are downloaded, and 1.9 GB are kept.
     */
    IOS_11_4_1("11.4.1", "15G77", "iPhone6,2",
            "https://updates.cdn-apple.com/2018/ios/091-74856-20180709-813FF9AE-7C1C-11E8-8A6E-A95B544C24EB/iPhone_4.0_64bit_11.4.1_15G77_Restore.ipsw"),

    /**
     * The last system of the iPhone 5s. Of its IPSW 1 GB is downloaded, and 2.2 GB are kept.
     */
    IOS_12_5_8("12.5.8", "16H88", "iPhone6,2",
            "https://updates.cdn-apple.com/2026WinterFCS/fullrestores/047-28551/FB7714DB-6E9C-4750-8012-082B09341569/iPhone_4.0_64bit_12.5.8_16H88_Restore.ipsw"),

    /**
     * The first system that the iPhone 5s does not have: it is the one of the iPhone SE, which has the same screen. Of its IPSW 1.3 GB
     * are downloaded, and 2.9 GB are kept.
     */
    IOS_13_7("13.7", "17H35", "iPhone8,4",
            "https://updates.cdn-apple.com/2020SummerFCS/fullrestores/001-42589/5DCCFD6A-6B08-453D-9F3B-9828F687B8AC/iPhone_4.0_64bit_13.7_17H35_Restore.ipsw"),

    /**
     * The last one that the iPhone SE has of this version. Of its IPSW 1.6 GB are downloaded, and 3.6 GB are kept.
     */
    IOS_14_8("14.8", "18H17", "iPhone8,4",
            "https://updates.cdn-apple.com/2021FallFCS/fullrestores/071-98012/0DFDF326-8C56-4C26-BFE9-EF5CF29EF8E1/iPhone_4.0_64bit_14.8_18H17_Restore.ipsw"),

    /**
     * The last one that the iPhone SE gets. Of its IPSW 1.8 GB are downloaded, and 3.7 GB are kept.
     */
    IOS_15_8_8("15.8.8", "19H422", "iPhone8,4",
            "https://updates.cdn-apple.com/2025FallFCS/fullrestores/122-77321/C113B49D-5014-4DEA-9C43-9AA3D772355B/iPhone_4.0_64bit_15.8.8_19H422_Restore.ipsw"),

    /**
     * The last one that the iPhone 8 gets. Of its IPSW 2.1 GB are downloaded. The libraries are in an image of their own, which is
     * compressed: it takes 3.7 GB on the disk until it is unpacked, and 4.4 GB are kept.
     */
    IOS_16_7_16("16.7.16", "20H392", "iPhone10,1",
            "https://updates.cdn-apple.com/2025FallFCS/fullrestores/122-77002/0281BFC6-38ED-485A-A8BE-8871861174B1/iPhone_4.7_P3_16.7.16_20H392_Restore.ipsw"),

    /**
     * The last one of iOS 17 that there is an IPSW of for an iPhone, here for the iPhone SE of the 2nd generation, whose screen is that of the
     * iPhone 8. The libraries are for arm64e, as with every iPhone since. Of its IPSW 2.4 GB are downloaded.
     * The image of the libraries takes 3.4 GB on the disk until it is unpacked, and 5.3 GB are kept.
     */
    IOS_17_7("17.7", "21H16", "iPhone12,8",
            "https://updates.cdn-apple.com/2024FallFCS/fullrestores/062-78884/388F9385-8AF0-43A5-9E5E-D5DB4D171296/iPhone12,8_17.7_21H16_Restore.ipsw"),

    /**
     * The last one that the iPhone XR gets. Of its IPSW 2.4 GB are downloaded, and 6.2 GB are kept.
     */
    IOS_18_7_13("18.7.13", "22H401", "iPhone11,8",
            "https://updates.cdn-apple.com/2026WinterFCS/51681690-e863-4114-baca-7e373222f6c2/iPhone11,8_18.7.13_22H401_Restore.ipsw"),

    /**
     * The last one of iOS 26, for the iPhone SE of the 2nd generation. Of its IPSW 2.8 GB are downloaded, and 7.3 GB are kept.
     */
    IOS_26_6_2("26.6.2", "23G90", "iPhone12,8",
            "https://updates.cdn-apple.com/2026SummerFCS/bde08c8a-2ce6-444f-9d92-13962ab7eacc/iPhone12,8_26.6.2_23G90_Restore.ipsw"),

    /**
     * For the iPhone SE of the 2nd generation too. Of its IPSW 3.3 GB are downloaded, and 8.6 GB are kept.
     */
    IOS_27_3_1("27.3.1", "24C101", "iPhone12,8",
            "https://updates.cdn-apple.com/2026FallFCS/9895b298-b076-4144-9ced-6f39ebc80cfe/iPhone12,8_27.3.1_24C101_Restore.ipsw");

    static final String SYSTEM_VERSION = "System/Library/CoreServices/SystemVersion.plist";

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
                NSDictionary system = PropertyList.parse(Files.readAllBytes(new File(file, SYSTEM_VERSION).toPath()));
                return find(system.get("ProductVersion").toString(), system.get("ProductBuildVersion").toString(), file);
            }
            try (Storage storage = new FileStorage(file)) {
                SystemPackage system = SystemPackage.open(storage);
                return find(system.getVersion(), system.getBuild(), file);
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
        if (!isComplete(directory)) {
            unpack(directory, () -> new HttpStorage(new URL(url)), "Downloading");
        }
        return directory;
    }

    /**
     * @param file an IPSW, or before iOS 10 the ZIP file of an update, or a directory that has the files of a system already
     * @return the directory with the files, which are unpacked when they are not there yet
     */
    public static File getFiles(File file) {
        Firmware firmware = identify(file);
        if (file.isDirectory()) {
            return file.getAbsoluteFile();
        }
        File directory = firmware.getDirectory();
        if (!isComplete(directory)) {
            firmware.unpack(directory, () -> new FileStorage(file), "Unpacking");
        }
        return directory;
    }

    private static Path getList(File directory) {
        return new File(directory.getPath() + ".list").toPath();
    }

    /**
     * An older version of unidbg may have unpacked less.
     */
    private static boolean isComplete(File directory) {
        try {
            Path list = getList(directory);
            return directory.exists() && Files.exists(list) && new String(Files.readAllBytes(list), StandardCharsets.UTF_8).equals(Selection.describe());
        } catch (IOException e) {
            throw new UncheckedIOException("Read what was unpacked to " + directory, e);
        }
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
                if (isComplete(directory)) {
                    return;
                }
                Path part = new File(directory.getPath() + ".part").toPath();
                if (directory.exists()) {
                    Progress.print(action + " what " + directory + " does not have yet of " + this);
                    Files.move(directory.toPath(), part);
                } else {
                    Progress.print(action + " " + this + " to " + directory + ", which is only done once");
                }
                File image = new File(directory.getPath() + ".image");
                try (Storage storage = source.open()) {
                    Progress.print("Read the list of files of " + storage);
                    SystemPackage.open(storage).copy(part, image, action);
                }
                Files.move(part, directory.toPath());
                Files.write(getList(directory), Selection.describe().getBytes(StandardCharsets.UTF_8));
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

}
