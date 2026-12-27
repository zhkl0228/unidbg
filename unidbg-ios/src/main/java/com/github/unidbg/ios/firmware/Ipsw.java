package com.github.unidbg.ios.firmware;

import com.dd.plist.NSArray;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSObject;
import com.dd.plist.PropertyListParser;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.CRC32;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;
import java.util.zip.ZipException;

/**
 * The firmware of a device as Apple offers it: a ZIP file. Since iOS 11.3 the image of the system is not compressed in it, so its
 * parts can be read without the rest, from a server too.
 */
final class Ipsw {

    private static final int END_SIGNATURE = 0x06054b50;
    private static final int END_SIZE = 22; // without a comment, which none has
    private static final int ENTRY_SIGNATURE = 0x02014b50;
    private static final int ENTRY_SIZE = 46;
    private static final int LOCAL_SIGNATURE = 0x04034b50;
    private static final int LOCAL_SIZE = 30;

    private static final int STORED = 0;
    private static final int DEFLATED = 8;

    private static final int BLOCK_SIZE = 1 << 20;

    private static final class Entry {
        private final int method;
        private final long packedSize;
        private final long size;
        private final long offset;
        private final int checksum;
        private Entry(int method, int checksum, long packedSize, long size, long offset) {
            this.method = method;
            this.packedSize = packedSize;
            this.size = size;
            this.offset = offset;
            this.checksum = checksum;
        }
    }

    private final Storage storage;
    private final Map<String, Entry> entries = new HashMap<>();
    private final NSDictionary manifest;

    Ipsw(Storage storage) throws IOException {
        this.storage = storage;
        ByteBuffer end = read(storage.getLength() - END_SIZE, END_SIZE, END_SIGNATURE);
        int count = end.getShort(10) & 0xffff;
        ByteBuffer directory = storage.read(Integer.toUnsignedLong(end.getInt(16)), end.getInt(12)).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < count; i++) {
            int start = directory.position();
            if (directory.getInt(start) != ENTRY_SIGNATURE) {
                throw new IOException("No entry " + i + " of " + count + " at " + start + " in the directory of " + storage);
            }
            byte[] name = new byte[directory.getShort(start + 28) & 0xffff];
            directory.position(start + ENTRY_SIZE);
            directory.get(name);
            entries.put(new String(name, StandardCharsets.UTF_8), new Entry(directory.getShort(start + 10), directory.getInt(start + 16), Integer.toUnsignedLong(directory.getInt(start + 20)),
                    Integer.toUnsignedLong(directory.getInt(start + 24)), Integer.toUnsignedLong(directory.getInt(start + 42))));
            directory.position(directory.position() + (directory.getShort(start + 30) & 0xffff) + (directory.getShort(start + 32) & 0xffff));
        }
        this.manifest = (NSDictionary) parse(read("BuildManifest.plist"));
    }

    private ByteBuffer read(long position, int length, int signature) throws IOException {
        ByteBuffer buffer = storage.read(position, length).order(ByteOrder.LITTLE_ENDIAN);
        if (buffer.getInt(0) != signature) {
            throw new IOException("Not the ZIP file of a firmware: " + storage + " has 0x" + Integer.toHexString(buffer.getInt(0)) + " at " + position + ", not 0x" + Integer.toHexString(signature));
        }
        return buffer;
    }

    static NSObject parse(byte[] plist) throws IOException {
        try {
            return PropertyListParser.parse(plist);
        } catch (IOException e) {
            throw e;
        } catch (Exception e) {
            throw new IOException("Not a property list: " + new String(plist, 0, Math.min(plist.length, 256), StandardCharsets.ISO_8859_1), e);
        }
    }

    private long getDataPosition(Entry entry) throws IOException {
        ByteBuffer header = read(entry.offset, LOCAL_SIZE, LOCAL_SIGNATURE);
        return entry.offset + LOCAL_SIZE + (header.getShort(26) & 0xffff) + (header.getShort(28) & 0xffff);
    }

    private byte[] read(String name) throws IOException {
        Entry entry = entries.get(name);
        if (entry.method != DEFLATED) {
            throw new IOException(name + " of " + storage + " has the compression method " + entry.method);
        }
        return Packed.inflate(storage.read(getDataPosition(entry), (int) entry.packedSize).array(), 0, (int) entry.packedSize, (int) entry.size, true);
    }

    String getVersion() {
        return manifest.get("ProductVersion").toString();
    }

    String getBuild() {
        return manifest.get("ProductBuildVersion").toString();
    }

    /**
     * The disk image of the system, which is the same for all devices of an IPSW.
     *
     * @param file where one that is compressed is unpacked to. It stays there, as the caller may go on with it another time.
     */
    Storage openSystem(File file) throws IOException {
        NSDictionary identity = (NSDictionary) ((NSArray) manifest.get("BuildIdentities")).objectAtIndex(0);
        String path = ((NSDictionary) ((NSDictionary) ((NSDictionary) identity.get("Manifest")).get("OS")).get("Info")).get("Path").toString();
        Entry entry = entries.get(path);
        if (entry.method == STORED) {
            return new StoragePart(storage, getDataPosition(entry), entry.size);
        }
        if (entry.method != DEFLATED) {
            throw new IOException(path + " of " + storage + " has the compression method " + entry.method);
        }
        if (!file.exists()) {
            unpack(entry, file);
        }
        return new FileStorage(file);
    }

    private void unpack(Entry entry, File file) throws IOException {
        Storage packed = new StoragePart(storage, getDataPosition(entry), entry.packedSize);
        if (storage instanceof FileStorage) {
            inflate(packed, entry, file);
            return;
        }
        File download = new File(file.getPath() + ".deflated"); // to go on with it after an interruption, which is not possible with what is unpacked
        copy(packed, download);
        try (Storage downloaded = new FileStorage(download)) {
            inflate(downloaded, entry, file);
        } catch (ZipException e) {
            Files.delete(download.toPath());
            throw e;
        }
        Files.delete(download.toPath());
    }

    private static void copy(Storage source, File file) throws IOException {
        try (FileChannel channel = FileChannel.open(file.toPath(), StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
            long start = channel.size(), size = source.getLength();
            Progress progress = new Progress("Downloading", size - start);
            for (long position = start; position < size; position = channel.size()) {
                ByteBuffer block = source.read(position, (int) Math.min(BLOCK_SIZE, size - position));
                while (block.hasRemaining()) {
                    channel.write(block);
                }
                progress.show(position - start);
            }
            progress.finish("The compressed image of the system with " + Progress.toMegabytes(size) + " is downloaded");
        }
    }

    private static void inflate(Storage packed, Entry entry, File file) throws IOException {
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
        if ((int) checksum.getValue() != entry.checksum) {
            throw new ZipException("The compressed image of the system is damaged: its CRC is 0x" + Long.toHexString(checksum.getValue()) + ", not 0x" + Integer.toHexString(entry.checksum));
        }
        Files.move(part, file.toPath());
        progress.finish("The image of the system with " + Progress.toMegabytes(entry.size) + " is decompressed");
    }

}
