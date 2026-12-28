package com.github.unidbg.ios.firmware;

import com.dd.plist.NSArray;
import com.dd.plist.NSDictionary;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.zip.CRC32;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;
import java.util.zip.ZipException;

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

    private static final int BLOCK_SIZE = 1 << 20;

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
        if (!entry.isDeflated()) {
            Storage image = archive.open(entry);
            return image.read(0, 4).getInt() == EncryptedImage.SIGNATURE ? new EncryptedImage(image) : image;
        }
        if (!file.exists()) {
            unpack(entry, file);
        }
        return new FileStorage(file);
    }

    private void unpack(ZipArchive.Entry entry, File file) throws IOException {
        File download = new File(file.getPath() + ".deflated"); // to go on with it after an interruption, which is not possible with what is unpacked
        try (Storage packed = archive.openLocally(entry, download)) {
            inflate(packed, entry, file);
        } catch (ZipException e) {
            Files.deleteIfExists(download.toPath());
            throw e;
        }
        Files.deleteIfExists(download.toPath());
    }

    private static void inflate(Storage packed, ZipArchive.Entry entry, File file) throws IOException {
        Path part = new File(file.getPath() + ".part").toPath();
        StorageStream stream = new StorageStream(packed);
        Progress progress = new Progress("Decompressing", packed.getLength());
        CRC32 checksum = new CRC32();
        Inflater inflater = new Inflater(true);
        try (InputStream in = new InflaterInputStream(stream, inflater, BLOCK_SIZE); OutputStream out = Files.newOutputStream(part)) {
            byte[] block = new byte[BLOCK_SIZE];
            for (int count = in.read(block); count != -1; count = in.read(block)) {
                checksum.update(block, 0, count);
                out.write(block, 0, count);
                progress.show(stream.getPosition());
            }
        } finally {
            inflater.end();
        }
        entry.check(checksum.getValue());
        Files.move(part, file.toPath());
        progress.finish("The image with " + Progress.toMegabytes(entry.size) + " is decompressed");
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
            copy(new ApfsVolume(new DiskImage(storage)), selection, directory, image.exists() ? "Unpacking" : action);
        }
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

    private static void copy(ApfsVolume volume, Selection selection, Path directory, String action) throws IOException {
        List<FileCopy> files = new ArrayList<>();
        ApfsVolume.Inode caches = volume.find(Selection.CACHE_DIRECTORY);
        if (caches != null) { // else it is in the cryptex
            selection.addCacheFiles(volume.list(caches));
        }
        for (Map.Entry<String, String> source : selection.getSources().entrySet()) {
            addFiles(volume, source.getValue(), directory.resolve(source.getKey()), files);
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
            return; // a link to a library, which is in the cache, or something that this system does not have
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
