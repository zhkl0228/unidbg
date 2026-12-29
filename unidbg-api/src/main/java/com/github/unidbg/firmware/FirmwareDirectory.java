package com.github.unidbg.firmware;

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

/**
 * The files of a system in <code>~/.unidbg/firmware</code>, see {@link UnidbgHome}. They are unpacked only once.
 */
public final class FirmwareDirectory {

    public interface Unpacker {

        /**
         * @param storage   the file that has the system
         * @param directory where the files go. What an attempt before has left there is used.
         * @param image     a file for what has to be downloaded or unpacked as a whole first, see {@link ZipArchive#openLocally} and
         *                  {@link ZipArchive#openUnpacked}. It stays there until all is done, as another attempt may go on with it.
         * @param action    what this is for the user, such as Downloading
         */
        void unpack(Storage storage, Path directory, File image, String action) throws IOException;

    }

    private interface Source {
        Storage open() throws IOException;
    }

    private final String name;
    private final String system;
    private final String selection;
    private final Unpacker unpacker;

    /**
     * @param name      of the directory
     * @param system    its name for the user
     * @param selection what tells whether files that were unpacked before, maybe by an older version of unidbg, are those of today
     */
    public FirmwareDirectory(String name, String system, String selection, Unpacker unpacker) {
        this.name = name;
        this.system = system;
        this.selection = selection;
        this.unpacker = unpacker;
    }

    /**
     * @return the directory with the files, which are downloaded when they are not there yet
     */
    public File download(String url) {
        return getFiles(() -> new HttpStorage(new URL(url)), "Downloading");
    }

    /**
     * @return the directory with the files, which are unpacked when they are not there yet
     */
    public File unpack(File file) {
        return getFiles(() -> new FileStorage(file), "Unpacking");
    }

    private static Path getList(File directory) {
        return new File(directory.getPath() + ".list").toPath();
    }

    private boolean isComplete(File directory) {
        try {
            Path list = getList(directory);
            return directory.exists() && Files.exists(list) && new String(Files.readAllBytes(list), StandardCharsets.UTF_8).equals(selection);
        } catch (IOException e) {
            throw new UncheckedIOException("Read what was unpacked to " + directory, e);
        }
    }

    /**
     * Another process may do the same at the time, so the second one waits.
     */
    private synchronized File getFiles(Source source, String action) {
        File directory = new File(UnidbgHome.getDirectory(), "firmware/" + name);
        if (isComplete(directory)) {
            return directory;
        }
        try {
            Files.createDirectories(directory.getParentFile().toPath());
            Path lockFile = new File(directory.getPath() + ".lock").toPath();
            try (FileChannel channel = FileChannel.open(lockFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE); FileLock ignored = lock(channel, directory)) {
                if (!isComplete(directory)) {
                    unpack(directory, source, action);
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(action + " " + system + " to " + directory + " failed: the next attempt goes on from there", e);
        }
        return directory;
    }

    private void unpack(File directory, Source source, String action) throws IOException {
        Path part = new File(directory.getPath() + ".part").toPath();
        if (directory.exists()) {
            Progress.print(action + " what " + directory + " does not have yet of " + system);
            Files.move(directory.toPath(), part);
        } else {
            Progress.print(action + " " + system + " to " + directory + ", which is only done once");
        }
        File image = new File(directory.getPath() + ".image");
        try (Storage storage = source.open()) {
            Progress.print("Read the list of files of " + storage);
            unpacker.unpack(storage, part, image, action);
        }
        Files.move(part, directory.toPath());
        Files.write(getList(directory), selection.getBytes(StandardCharsets.UTF_8));
        ZipArchive.deleteLocal(image);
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
