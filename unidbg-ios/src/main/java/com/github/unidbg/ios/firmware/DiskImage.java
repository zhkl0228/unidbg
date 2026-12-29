package com.github.unidbg.ios.firmware;

import com.dd.plist.NSArray;
import com.dd.plist.NSData;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSObject;
import com.github.unidbg.firmware.Packed;
import com.github.unidbg.firmware.Storage;
import org.apache.commons.io.IOUtils;
import org.tukaani.xz.XZInputStream;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;
import java.util.TreeMap;

/**
 * The partition with the files in a disk image (UDIF), whose chunks are packed one by one, or that of an image that has nothing
 * but APFS.
 */
final class DiskImage {

    private static final int TRAILER_SIZE = 512;
    private static final int TRAILER_SIGNATURE = 0x6b6f6c79; // koly
    private static final int PARTITION_SIGNATURE = 0x6d697368; // mish

    private static final int CONTAINER_SIGNATURE = 0x4e585342; // NXSB, which APFS begins with
    private static final int CONTAINER_SIGNATURE_OFFSET = 32;

    private static final int SECTOR_SIZE = 512;

    private static final int CHUNK_ZERO = 0;
    private static final int CHUNK_RAW = 1;
    private static final int CHUNK_FREE = 2;
    private static final int CHUNK_ZLIB = 0x80000005;
    private static final int CHUNK_BZIP2 = 0x80000006;
    private static final int CHUNK_LZFSE = 0x80000007;
    private static final int CHUNK_XZ = 0x80000008;
    private static final int CHUNK_END = 0xffffffff;

    private static final int CHUNK_SIZE = 1 << 20;
    private static final int CACHED_CHUNKS = 32;

    private static final class Chunk {
        private final int type;
        private final long size;
        private final long offset;
        private final int packedSize;
        private Chunk(int type, long size, long offset, int packedSize) {
            this.type = type;
            this.size = size;
            this.offset = offset;
            this.packedSize = packedSize;
        }

        private boolean isEmpty() {
            return type == CHUNK_ZERO || type == CHUNK_FREE;
        }
    }

    private static final List<String> TYPES = Arrays.asList("Apple_APFS", "Apple_HFS", "Apple_HFSX",
            "7C3457EF-0000-11AA-AA11-00306543ECAC"); // that of APFS, which has no name before iOS 11

    private final Storage storage;
    private final NavigableMap<Long, Chunk> chunks = new TreeMap<>(); // by the position

    private final Map<Long, byte[]> cache = new LinkedHashMap<Long, byte[]>(16, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Long, byte[]> eldest) {
            return size() > CACHED_CHUNKS;
        }
    };

    DiskImage(Storage storage) throws IOException {
        this.storage = storage;
        if (storage.read(CONTAINER_SIGNATURE_OFFSET, 4).getInt() == CONTAINER_SIGNATURE) {
            for (long position = 0; position < storage.getLength(); position += CHUNK_SIZE) {
                int size = (int) Math.min(CHUNK_SIZE, storage.getLength() - position);
                chunks.put(position, new Chunk(CHUNK_RAW, size, position, (int) storage.getStoredSize(position, size)));
            }
            return;
        }
        if (!isPacked(storage)) {
            throw new IOException("No disk image, or one that is encrypted, as in an IPSW before iOS 10: 0x" + Integer.toHexString(readTrailer(storage).getInt(0)) + " at its end");
        }
        NSDictionary plist = PropertyList.parse(readTable(storage));
        ByteBuffer partition = findPartition((NSArray) ((NSDictionary) plist.get("resource-fork")).get("blkx"));
        if (partition.getInt(0) != PARTITION_SIGNATURE) {
            throw new IOException("No partition: 0x" + Integer.toHexString(partition.getInt(0)));
        }
        long length = partition.getLong(16) * SECTOR_SIZE;
        partition.position(200);
        int count = partition.getInt();
        long end = 0;
        for (int i = 0; i < count; i++) {
            int type = partition.getInt();
            partition.getInt(); // a comment
            long position = partition.getLong() * SECTOR_SIZE;
            Chunk chunk = new Chunk(type, partition.getLong() * SECTOR_SIZE, partition.getLong(), (int) partition.getLong());
            if (position != end || (type == CHUNK_END) != (i == count - 1)) {
                throw new IOException("Chunk " + i + " of " + count + " is of type 0x" + Integer.toHexString(type) + " at " + position + ", not at " + end);
            }
            if (type != CHUNK_END) {
                chunks.put(position, chunk);
                end += chunk.size;
            }
        }
        if (end != length) {
            throw new IOException("The chunks have " + end + " of " + length + " bytes");
        }
    }

    /**
     * @return whether it is a disk image that has a table of chunks
     */
    static boolean isPacked(Storage storage) throws IOException {
        return storage.getLength() > TRAILER_SIZE && readTrailer(storage).getInt(0) == TRAILER_SIGNATURE;
    }

    private static ByteBuffer readTrailer(Storage storage) throws IOException {
        return storage.read(storage.getLength() - TRAILER_SIZE, TRAILER_SIZE);
    }

    /**
     * @return the property list with the chunks of each partition, and with its checksum
     */
    static byte[] readTable(Storage storage) throws IOException {
        ByteBuffer trailer = readTrailer(storage);
        return storage.read(trailer.getLong(216), (int) trailer.getLong(224)).array();
    }

    private static ByteBuffer findPartition(NSArray partitions) throws IOException {
        for (NSObject object : partitions.getArray()) {
            NSDictionary partition = (NSDictionary) object;
            String name = partition.get("Name").toString();
            if (name.equals("Apple_APFS") || TYPES.stream().anyMatch(type -> name.contains("(" + type + " : "))) { // the first since iOS 14
                return ByteBuffer.wrap(((NSData) partition.get("Data")).bytes());
            }
        }
        throw new IOException("No partition with files: " + partitions.toXMLPropertyList());
    }

    private final Set<Chunk> planned = new HashSet<>();
    private long plannedSize;

    /**
     * Something that will be read, for {@link #getPlannedSize}.
     */
    void plan(long position, long length) {
        for (Chunk chunk : chunks.subMap(chunks.floorKey(position), position + length).values()) {
            if (planned.add(chunk)) {
                plannedSize += chunk.packedSize;
            }
        }
    }

    /**
     * @return how much of what is planned was not read yet, packed as it is in the image
     */
    long getPlannedSize() {
        return plannedSize;
    }

    ByteBuffer read(long position, int length) throws IOException {
        ByteBuffer buffer = ByteBuffer.allocate(length);
        while (buffer.hasRemaining()) {
            long next = position + buffer.position();
            Map.Entry<Long, Chunk> entry = chunks.floorEntry(next);
            Chunk chunk = entry.getValue();
            long start = next - entry.getKey();
            int count = (int) Math.min(buffer.remaining(), chunk.size - start);
            if (chunk.isEmpty()) {
                buffer.position(buffer.position() + count);
            } else {
                buffer.put(getChunk(entry.getKey(), chunk), (int) start, count);
            }
        }
        buffer.flip();
        return buffer;
    }

    private byte[] getChunk(long position, Chunk chunk) throws IOException {
        byte[] data = cache.get(position);
        if (data == null) {
            data = unpack(chunk);
            cache.put(position, data);
        }
        if (planned.remove(chunk)) {
            plannedSize -= chunk.packedSize;
        }
        return data;
    }

    private byte[] unpack(Chunk chunk) throws IOException {
        int size = (int) chunk.size;
        if (chunk.type == CHUNK_RAW) { // the storage itself may have packed it, so that is no more than the size to download
            return storage.read(chunk.offset, size).array();
        }
        byte[] data = storage.read(chunk.offset, chunk.packedSize).array();
        switch (chunk.type) {
            case CHUNK_ZLIB:
                return Packed.inflate(data, 0, data.length, size, false);
            case CHUNK_BZIP2:
                return Bzip2.unpack(data, size);
            case CHUNK_LZFSE:
                return Lzfse.unpack(data, size);
            case CHUNK_XZ:
                return IOUtils.readFully(new XZInputStream(new ByteArrayInputStream(data)), size);
            default:
                throw new IOException("Chunk of type 0x" + Integer.toHexString(chunk.type) + ", " + chunk.packedSize + " bytes at " + chunk.offset);
        }
    }

}
