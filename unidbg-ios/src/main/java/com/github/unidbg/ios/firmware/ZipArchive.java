package com.github.unidbg.ios.firmware;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipException;

/**
 * A ZIP file of which only parts are read, as it may be on a server.
 */
final class ZipArchive {

    private static final int END_SIGNATURE = 0x06054b50;
    private static final int END_SIZE = 22; // without a comment, which none has
    private static final int LOCATOR_SIGNATURE = 0x07064b50; // before the end of a file with more than 4 GB
    private static final int LOCATOR_SIZE = 20;
    private static final int LARGE_END_SIGNATURE = 0x06064b50;
    private static final int LARGE_END_SIZE = 56;
    private static final int ENTRY_SIGNATURE = 0x02014b50;
    private static final int ENTRY_SIZE = 46;
    private static final int LOCAL_SIGNATURE = 0x04034b50;
    private static final int LOCAL_SIZE = 30;

    private static final int ZIP64 = 1; // which an IPSW since iOS 13 has for all entries, however small they are

    private static final int STORED = 0;
    private static final int DEFLATED = 8;

    private static final int BLOCK_SIZE = 1 << 20;

    static final class Entry {
        final String name;
        final long packedSize;
        final long size;
        final long offset;
        private final int method;
        private final int checksum;
        private Entry(String name, int method, int checksum, long packedSize, long size, long offset) {
            this.name = name;
            this.method = method;
            this.checksum = checksum;
            this.packedSize = packedSize;
            this.size = size;
            this.offset = offset;
        }
        boolean isDeflated() throws IOException {
            if (method != STORED && method != DEFLATED) {
                throw new IOException(name + " has the compression method " + method);
            }
            return method == DEFLATED;
        }
        void check(long crc) throws ZipException {
            if ((int) crc != checksum) {
                throw new ZipException(name + " is damaged: its CRC is 0x" + Long.toHexString(crc) + ", not 0x" + Integer.toHexString(checksum));
            }
        }
    }

    private final Storage storage;
    private final Map<String, Entry> entries = new HashMap<>();

    ZipArchive(Storage storage) throws IOException {
        this.storage = storage;
        ByteBuffer end = read(storage.getLength() - END_SIZE, END_SIZE, END_SIGNATURE);
        ByteBuffer directory = storage.read(end.getInt(16) == -1 ? readLargeStart() : Integer.toUnsignedLong(end.getInt(16)), end.getInt(12)).order(ByteOrder.LITTLE_ENDIAN);
        while (directory.hasRemaining()) { // the number of entries is there too, but has only 16 bits: iOS 7.1.2 has 69323
            int start = directory.position();
            if (directory.getInt(start) != ENTRY_SIGNATURE) {
                throw new IOException("No entry at " + start + " in the directory of " + storage);
            }
            byte[] bytes = new byte[directory.getShort(start + 28) & 0xffff];
            directory.position(start + ENTRY_SIZE);
            directory.get(bytes);
            String name = new String(bytes, StandardCharsets.UTF_8);
            ByteBuffer extra = directory.slice().order(ByteOrder.LITTLE_ENDIAN);
            extra.limit(directory.getShort(start + 30) & 0xffff);
            ByteBuffer large = findLargeValues(extra);
            long size = readValue(directory, start + 24, large), packedSize = readValue(directory, start + 20, large), offset = readValue(directory, start + 42, large);
            entries.put(name, new Entry(name, directory.getShort(start + 10), directory.getInt(start + 16), packedSize, size, offset));
            directory.position(directory.position() + extra.limit() + (directory.getShort(start + 32) & 0xffff));
        }
    }

    /**
     * @return the offset of the directory, which is behind the first 4 GB
     */
    private long readLargeStart() throws IOException {
        ByteBuffer locator = read(storage.getLength() - END_SIZE - LOCATOR_SIZE, LOCATOR_SIZE, LOCATOR_SIGNATURE);
        return read(locator.getLong(8), LARGE_END_SIZE, LARGE_END_SIGNATURE).getLong(48);
    }

    /**
     * @return the extra field of ZIP64, null when the entry has none
     */
    private static ByteBuffer findLargeValues(ByteBuffer extra) {
        while (extra.hasRemaining()) {
            int id = extra.getShort(), size = extra.getShort() & 0xffff;
            if (id == ZIP64) {
                return extra;
            }
            extra.position(extra.position() + size);
        }
        return null;
    }

    /**
     * @param large where the value is when the entry itself has no place for it, behind those that were read before
     */
    private static long readValue(ByteBuffer directory, int position, ByteBuffer large) {
        int value = directory.getInt(position);
        return value == -1 ? large.getLong() : Integer.toUnsignedLong(value);
    }

    private ByteBuffer read(long position, int length, int signature) throws IOException {
        ByteBuffer buffer = storage.read(position, length).order(ByteOrder.LITTLE_ENDIAN);
        if (buffer.getInt(0) != signature) {
            throw new IOException("Not the ZIP file of a firmware: " + storage + " has 0x" + Integer.toHexString(buffer.getInt(0)) + " at " + position + ", not 0x" + Integer.toHexString(signature));
        }
        return buffer;
    }

    /**
     * @return null when there is none
     */
    Entry find(String name) {
        return entries.get(name);
    }

    List<Entry> getEntries() {
        return new ArrayList<>(entries.values());
    }

    /**
     * @return the unpacked content of a small file
     */
    @SuppressWarnings("resource")
    byte[] read(String name) throws IOException {
        Entry entry = entries.get(name);
        byte[] packed = open(entry).read(0, (int) entry.packedSize).array();
        return entry.isDeflated() ? Packed.inflate(packed, 0, packed.length, (int) entry.size, true) : packed;
    }

    /**
     * @return the content as it is in the file, which is packed or not
     */
    Storage open(Entry entry) throws IOException {
        ByteBuffer header = read(entry.offset, LOCAL_SIZE, LOCAL_SIGNATURE);
        long start = entry.offset + LOCAL_SIZE + (header.getShort(26) & 0xffff) + (header.getShort(28) & 0xffff);
        return new StoragePart(storage, start, entry.packedSize);
    }

    /**
     * As {@link #open}, for what can only be unpacked from the start: from a server it is downloaded first, which goes on after an
     * interruption.
     *
     * @param download where that is put, and stays
     */
    Storage openLocally(Entry entry, File download) throws IOException {
        Storage packed = open(entry);
        if (storage instanceof FileStorage) {
            return packed;
        }
        long start = download.length(), size = packed.getLength();
        if (start < size) {
            Progress progress = new Progress("Downloading", size - start);
            try (OutputStream out = new FileOutputStream(download, true)) {
                for (long position = start; position < size; position += BLOCK_SIZE) {
                    out.write(packed.read(position, (int) Math.min(BLOCK_SIZE, size - position)).array());
                    progress.show(position - start);
                }
            }
            progress.finish(entry.name + " with " + Progress.toMegabytes(size) + " is downloaded");
        }
        return new FileStorage(download);
    }

}
