package com.github.unidbg.ios.firmware;

import com.github.unidbg.firmware.Progress;

import java.io.IOException;
import java.nio.channels.Channels;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

/**
 * Copies files of a disk image to a directory, in the order that they have in the image. An attempt before may have copied a part
 * of them.
 */
final class FileCopies {

    private final class FileCopy {

        private final VolumeFile file;
        private final Path target;
        private final long size;
        private final long start; // what an attempt before has written
        private final long position;

        private FileCopy(VolumeFile file, Path target) throws IOException {
            this.file = file;
            this.target = target;
            this.size = file.getSize();
            this.start = Files.exists(target) && !file.isCompressed() ? Files.size(target) : 0;
            this.position = file.plan(start);
        }

        private void write(Runnable onRead) throws IOException {
            Files.createDirectories(target.getParent());
            try (FileChannel channel = FileChannel.open(target, StandardOpenOption.CREATE, StandardOpenOption.WRITE)) {
                channel.position(start);
                file.write(start, Channels.newOutputStream(channel), onRead);
            }
            if (file.isExecutable() && !target.toFile().setExecutable(true)) {
                throw new IOException("Make " + target + " executable");
            }
        }
    }

    private final DiskImage image;
    private final List<FileCopy> files = new ArrayList<>();

    FileCopies(DiskImage image) {
        this.image = image;
    }

    void add(VolumeFile file, Path target) throws IOException {
        if (!Files.exists(target) || Files.size(target) != file.getSize()) {
            files.add(new FileCopy(file, target));
        }
    }

    /**
     * @param action what this is for the user, such as Unpacking
     */
    void run(String action) throws IOException {
        files.sort(Comparator.comparingLong(file -> file.position));
        long size = files.stream().mapToLong(file -> file.size - file.start).sum();
        long total = image.getPlannedSize();
        Progress progress = new Progress(action, total);
        for (FileCopy file : files) {
            file.write(() -> progress.show(total - image.getPlannedSize()));
        }
        progress.finish(files.size() + " files with " + Progress.toMegabytes(size) + " are unpacked");
    }

}
