package com.github.unidbg.ios.firmware;

import com.dd.plist.NSArray;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSObject;
import com.dd.plist.PropertyListParser;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/**
 * The firmware of a device as Apple offers it: a ZIP file, in which the image of the system is not compressed. So its parts can
 * be read without the rest, from a server too.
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

    private static final class Entry {
        private final int method;
        private final long packedSize;
        private final long size;
        private final long offset;
        private Entry(int method, long packedSize, long size, long offset) {
            this.method = method;
            this.packedSize = packedSize;
            this.size = size;
            this.offset = offset;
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
            entries.put(new String(name, StandardCharsets.UTF_8), new Entry(directory.getShort(start + 10), Integer.toUnsignedLong(directory.getInt(start + 20)),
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
     */
    DiskImage openSystem() throws IOException {
        NSDictionary identity = (NSDictionary) ((NSArray) manifest.get("BuildIdentities")).objectAtIndex(0);
        String path = ((NSDictionary) ((NSDictionary) ((NSDictionary) identity.get("Manifest")).get("OS")).get("Info")).get("Path").toString();
        Entry entry = entries.get(path);
        if (entry.method != STORED) {
            throw new IOException(path + " of " + storage + " has the compression method " + entry.method);
        }
        return new DiskImage(storage, getDataPosition(entry), entry.size);
    }

}
