package com.github.unidbg.firmware;

import org.apache.commons.codec.binary.Hex;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipException;

/**
 * A ZIP file of which only parts are read, as it may be on a server.
 */
public final class ZipArchive {

    private static final int END_SIGNATURE = 0x06054b50;
    private static final int END_SIZE = 22;
    private static final int MAX_COMMENT_SIZE = 4095; // behind it: a module of Android has zeros there up to a multiple of 4096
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

    public static final class Entry {
        public final String name;
        public final long packedSize;
        public final long size;
        public final long offset;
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
        public boolean isDeflated() throws IOException {
            if (method != STORED && method != DEFLATED) {
                throw new IOException(name + " has the compression method " + method);
            }
            return method == DEFLATED;
        }
        public void check(long crc) throws ZipException {
            if ((int) crc != checksum) {
                throw new ZipException(name + " is damaged: its CRC is 0x" + Long.toHexString(crc) + ", not 0x" + Integer.toHexString(checksum));
            }
        }
    }

    private final Storage storage;
    private final Map<String, Entry> entries = new HashMap<>();

    public ZipArchive(Storage storage) throws IOException {
        this.storage = storage;
        long endOffset = findEnd();
        ByteBuffer end = read(endOffset, END_SIZE, END_SIGNATURE);
        ByteBuffer directory = storage.read(end.getInt(16) == -1 ? readLargeStart(endOffset) : Integer.toUnsignedLong(end.getInt(16)), end.getInt(12)).order(ByteOrder.LITTLE_ENDIAN);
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

    private long findEnd() throws IOException {
        int size = (int) Math.min(storage.getLength(), END_SIZE + MAX_COMMENT_SIZE);
        long start = storage.getLength() - size;
        ByteBuffer last = storage.read(start, size).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = size - END_SIZE; i >= 0; i--) {
            if (last.getInt(i) == END_SIGNATURE && i + END_SIZE + (last.getShort(i + 20) & 0xffff) == size) {
                return start + i;
            }
        }
        throw new IOException("Not a ZIP file, or not all of it: " + storage + " ends with " + Hex.encodeHexString(Arrays.copyOfRange(last.array(), size - END_SIZE, size)));
    }

    /**
     * @return the offset of the directory, which is behind the first 4 GB
     */
    private long readLargeStart(long end) throws IOException {
        ByteBuffer locator = read(end - LOCATOR_SIZE, LOCATOR_SIZE, LOCATOR_SIGNATURE);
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
            throw new IOException(storage + " has 0x" + Integer.toHexString(buffer.getInt(0)) + " at " + position + ", not 0x" + Integer.toHexString(signature));
        }
        return buffer;
    }

    /**
     * @return null when there is none
     */
    public Entry find(String name) {
        return entries.get(name);
    }

    public List<Entry> getEntries() {
        return new ArrayList<>(entries.values());
    }

    /**
     * @return the unpacked content of a small file
     */
    @SuppressWarnings("resource")
    public byte[] read(String name) throws IOException {
        Entry entry = entries.get(name);
        byte[] packed = open(entry).read(0, (int) entry.packedSize).array();
        return entry.isDeflated() ? Packed.inflate(packed, 0, packed.length, (int) entry.size, true) : packed;
    }

    /**
     * @return the content as it is in the file, which is packed or not
     */
    public Storage open(Entry entry) throws IOException {
        ByteBuffer header = read(entry.offset, LOCAL_SIZE, LOCAL_SIGNATURE);
        long start = entry.offset + LOCAL_SIZE + (header.getShort(26) & 0xffff) + (header.getShort(28) & 0xffff);
        return new StoragePart(storage, start, entry.packedSize);
    }

    /**
     * As {@link #open}, for what is read from the start to the end: from a server it is downloaded as far as it is read, which goes on
     * after an interruption.
     *
     * @param download where that is put, and stays
     */
    public Storage openLocally(Entry entry, File download) throws IOException {
        Storage content = open(entry);
        return storage instanceof FileStorage ? content : new DownloadedStorage(content, download);
    }

    /**
     * @return where a packed entry is as it was downloaded, until all of it is unpacked
     */
    static File getDownload(File file) {
        return new File(file.getPath() + ".deflated");
    }

    /**
     * @return where the content of a packed entry is until there is all of it
     */
    static File getPart(File file) {
        return new File(file.getPath() + ".part");
    }

    /**
     * @param file where one that is packed is unpacked to, as far as it is read. When there is all of it, the next attempt finds it there.
     */
    public Storage openUnpacked(Entry entry, File file) throws IOException {
        if (!entry.isDeflated()) {
            return open(entry);
        }
        if (file.exists()) {
            return new FileStorage(file);
        }
        return new InflatedStorage(entry, openLocally(entry, getDownload(file)), file);
    }

    /**
     * Deletes what {@link #openLocally} and {@link #openUnpacked} have left.
     */
    public static void deleteLocal(File file) throws IOException {
        for (File each : new File[]{file, getPart(file), getDownload(file)}) {
            Files.deleteIfExists(each.toPath());
        }
    }

}
