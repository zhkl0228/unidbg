package com.github.unidbg.ios.firmware;

import com.dd.plist.NSArray;
import com.dd.plist.NSDictionary;
import com.github.unidbg.firmware.Storage;
import com.github.unidbg.firmware.ZipArchive;

import java.io.File;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Map;

/**
 * The firmware of a device as Apple offers it for a restore, which has an image of the system: since iOS 10 one that is not
 * encrypted. Since iOS 11.3 it is not compressed, so its parts can be read without the rest, from a server too. Since iOS 16 the
 * libraries have an image of their own, a cryptex, which can be updated without the rest. That one is compressed. Since iOS 18 both
 * are encrypted, but with a key that Apple gives everybody.
 */
final class Ipsw implements SystemPackage {

    static final String MANIFEST = "BuildManifest.plist";

    static final String SYSTEM = "OS";
    static final String CRYPTEX = "Cryptex1,SystemOS";

    private final ZipArchive archive;
    private final NSDictionary manifest;
    private final NSDictionary images;

    Ipsw(ZipArchive archive) throws IOException {
        this.archive = archive;
        this.manifest = PropertyList.parse(archive.read(MANIFEST));
        this.images = (NSDictionary) ((NSDictionary) ((NSArray) manifest.get("BuildIdentities")).objectAtIndex(0)).get("Manifest"); // the same for all devices
    }

    @Override
    public String getVersion() {
        return manifest.get("ProductVersion").toString();
    }

    @Override
    public String getBuild() {
        return manifest.get("ProductBuildVersion").toString();
    }

    /**
     * @param name {@link #SYSTEM} or {@link #CRYPTEX}
     * @param file where one that is compressed is unpacked to
     */
    Storage openImage(String name, File file) throws IOException {
        String path = ((NSDictionary) ((NSDictionary) images.get(name)).get("Info")).get("Path").toString();
        ZipArchive.Entry entry = archive.find(path);
        Storage image = archive.openUnpacked(entry, file);
        image.prepare(image.getLength()); // a disk image is read from its end
        return image.read(0, 4).getInt() == EncryptedImage.SIGNATURE ? new EncryptedImage(image) : image;
    }

    @Override
    public void copy(Path directory, File image, String action) throws IOException {
        copy(SYSTEM, new Selection(), directory, image, action);
        if (images.containsKey(CRYPTEX)) {
            copy(CRYPTEX, Selection.ofCryptex(), directory, image, action);
        }
    }

    private void copy(String name, Selection selection, Path directory, File image, String action) throws IOException {
        try (Storage storage = openImage(name, image)) {
            copy(new DiskImage(storage), selection, directory, image.exists() ? "Unpacking" : action);
        }
    }

    private static void copy(DiskImage image, Selection selection, Path directory, String action) throws IOException {
        ApfsVolume volume = new ApfsVolume(image);
        ApfsVolume.Inode caches = volume.find(Selection.CACHE_DIRECTORY);
        if (caches != null) { // else it is in the cryptex
            selection.addCacheFiles(caches.list());
        }
        FileCopies copies = new FileCopies(image);
        for (Map.Entry<String, String> source : selection.getSources().entrySet()) {
            addFiles(volume, source.getValue(), directory.resolve(source.getKey()), copies);
        }
        copies.run(action);
    }

    private static void addFiles(ApfsVolume volume, String path, Path target, FileCopies copies) throws IOException {
        ApfsVolume.Inode file = volume.find(path);
        if (file == null) {
            return; // a link to a library, which is in the cache, or something that this system does not have
        }
        if (!file.isDirectory()) {
            copies.add(file, target);
            return;
        }
        for (String name : file.list()) {
            addFiles(volume, path + "/" + name, target.resolve(name), copies);
        }
    }

}
