package com.github.unidbg.firmware;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.util.zip.CRC32;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;
import java.util.zip.ZipException;

/**
 * The content of a packed entry, which is unpacked to a file as far as it is read.
 */
final class InflatedStorage implements Storage {

    private static final int BLOCK_SIZE = 1 << 20;

    private final ZipArchive.Entry entry;
    private final Storage packed;
    private final File file;
    private final byte[] block = new byte[BLOCK_SIZE];
    private final CRC32 checksum = new CRC32();
    private final Inflater inflater = new Inflater(true);
    private final InputStream in;
    private FileStorage unpacked;

    /**
     * @param packed which is closed with this
     * @param file   where the content is when there is all of it
     */
    InflatedStorage(ZipArchive.Entry entry, Storage packed, File file) throws IOException {
        this.entry = entry;
        this.packed = packed;
        this.file = file;
        this.in = new InflaterInputStream(new StorageStream(packed), inflater, BLOCK_SIZE);
        this.unpacked = new FileStorage(ZipArchive.getPart(file), StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.READ, StandardOpenOption.WRITE);
    }

    @Override
    public long getLength() {
        return entry.size;
    }

    /**
     * @throws ZipException when the packed data is damaged. A file that was downloaded is deleted then, as the next attempt would go on with it.
     */
    private void unpack() throws IOException {
        try {
            int count = in.read(block);
            checksum.update(block, 0, count);
            unpacked.append(block, count);
            if (unpacked.getLength() == entry.size) {
                entry.check(checksum.getValue());
                close();
                Files.move(ZipArchive.getPart(file).toPath(), file.toPath());
                Files.deleteIfExists(ZipArchive.getDownload(file).toPath());
                unpacked = new FileStorage(file);
            }
        } catch (ZipException e) {
            close();
            ZipArchive.deleteLocal(file);
            throw e;
        }
    }

    @Override
    public ByteBuffer read(long position, int length) throws IOException {
        while (unpacked.getLength() < position + length) {
            unpack();
        }
        return unpacked.read(position, length);
    }

    @Override
    public void prepare(long end) throws IOException {
        long start = unpacked.getLength();
        if (start >= end) {
            return;
        }
        Progress progress = new Progress(packed instanceof DownloadedStorage ? "Downloading and unpacking" : "Unpacking", end - start);
        while (unpacked.getLength() < end) {
            unpack();
            progress.show(unpacked.getLength() - start);
        }
        progress.finish(Progress.toMegabytes(end) + " of " + entry.name + " are unpacked");
    }

    @Override
    public void close() throws IOException {
        inflater.end();
        packed.close();
        unpacked.close();
    }

    @Override
    public String toString() {
        return entry.name + " in " + packed;
    }

}
