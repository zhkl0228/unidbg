package com.github.unidbg.ios.firmware;

import com.github.unidbg.firmware.FileStorage;
import com.github.unidbg.firmware.Storage;
import com.github.unidbg.firmware.UnpackedDirectory;
import org.apache.commons.codec.digest.DigestUtils;
import org.apache.commons.io.FilenameUtils;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;

/**
 * The disk image that an app of macOS comes in.
 */
public final class AppImage {

    private static final String APP = ".app";

    private AppImage() {
    }

    /**
     * @return whether the file is a disk image
     */
    public static boolean isImage(File file) {
        try (Storage storage = new FileStorage(file)) {
            return DiskImage.isPacked(storage);
        } catch (IOException e) {
            throw new UncheckedIOException("Read the end of " + file, e);
        }
    }

    /**
     * @return the directory of the app, which is unpacked when it is not there yet
     */
    public static File getApp(File file) {
        String name;
        String checksum;
        try (Storage storage = new FileStorage(file)) {
            name = findApp(Volume.open(new DiskImage(storage)).getRoot());
            checksum = DigestUtils.sha1Hex(DiskImage.readTable(storage));
        } catch (IOException e) {
            throw new UncheckedIOException("Look for the app in " + file, e);
        }
        String directory = "apps/" + FilenameUtils.getBaseName(file.getName()) + "_" + checksum.substring(0, 16);
        return new File(new UnpackedDirectory(directory, name, name, (storage, target, image, action) -> copy(new DiskImage(storage), name, target, action)).unpack(file), name);
    }

    private static String findApp(VolumeFile root) throws IOException {
        List<String> apps = root.list().stream().filter(name -> name.endsWith(APP)).collect(Collectors.toList());
        if (apps.size() != 1) {
            throw new IOException("Not one app, but these files: " + root.list());
        }
        return apps.get(0);
    }

    private static void copy(DiskImage image, String name, Path directory, String action) throws IOException {
        FileCopies copies = new FileCopies(image);
        Map<Path, Path> links = new TreeMap<>();
        addFiles(Volume.open(image).getRoot().getEntry(name), directory.resolve(name), copies, links);
        copies.run(action);
        createLinks(links);
    }

    /**
     * Windows has links to files and links to directories, and Java makes the one that fits what is there: so each link comes
     * after what it leads to, which may go through other links.
     *
     * @param links what each of them leads to
     */
    private static void createLinks(Map<Path, Path> links) throws IOException {
        while (!links.isEmpty()) {
            List<Path> ready = links.keySet().stream().filter(link -> Files.exists(link.resolveSibling(links.get(link)))).collect(Collectors.toList());
            for (Path link : ready.isEmpty() ? new ArrayList<>(links.keySet()) : ready) { // the last ones lead nowhere
                Path target = links.remove(link);
                if (!Files.isSymbolicLink(link)) {
                    Files.createSymbolicLink(link, target);
                }
            }
        }
    }

    private static void addFiles(VolumeFile file, Path target, FileCopies copies, Map<Path, Path> links) throws IOException {
        if (file.isLink()) {
            links.put(target, Paths.get(file.readLink()));
            return;
        }
        if (!file.isDirectory()) {
            copies.add(file, target);
            return;
        }
        Files.createDirectories(target);
        for (String name : file.list()) {
            Path entry = target.resolve(name).normalize();
            if (!target.equals(entry.getParent())) { // nothing goes outside of the app
                throw new IOException("A file with the name " + name + " in " + target);
            }
            addFiles(file.getEntry(name), entry, copies, links);
        }
    }

}
