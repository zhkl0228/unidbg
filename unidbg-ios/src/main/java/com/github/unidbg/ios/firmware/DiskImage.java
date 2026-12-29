package com.github.unidbg.ios.firmware;

import com.dd.plist.NSArray;
import com.dd.plist.NSData;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSObject;
import com.github.unidbg.firmware.Packed;
import com.github.unidbg.firmware.Storage;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;
import java.util.TreeMap;

/**
 * The APFS partition of a disk image (UDIF), whose chunks are packed one by one, or of one that has nothing else.
 */
final class DiskImage {

    private static final int TRAILER_SIZE = 512;
    private static final int TRAILER_SIGNATURE = 0x6b6f6c79; // koly
    private static final int PARTITION_SIGNATURE = 0x6d697368; // mish

    private static final int CONTAINER_SIGNATURE = 0x4e585342; // NXSB, which APFS begins with
    private static final int CONTAINER_SIGNATURE_OFFSET = 32;

    private static final int SECTOR_SIZE = 512;

    private static final int CHUNK_RAW = 1;
    private static final int CHUNK_ZERO = 2;
    private static final int CHUNK_ZLIB = 0x80000005;
    private static final int CHUNK_LZFSE = 0x80000007;
    private static final int CHUNK_END = 0xffffffff;

    private static final int CHUNK_SIZE = 1 << 20;
    private static final int CACHED_CHUNKS = 32;

    private static final class Chunk {
        private final int type;
        private final int size;
        private final long offset;
        private final int packedSize;
        private Chunk(int type, int size, long offset, int packedSize) {
            this.type = type;
            this.size = size;
            this.offset = offset;
            this.packedSize = packedSize;
        }
    }

    private static final String APFS = "7C3457EF-0000-11AA-AA11-00306543ECAC"; // the type of a partition, which has no name before iOS 11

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
        ByteBuffer trailer = storage.read(storage.getLength() - TRAILER_SIZE, TRAILER_SIZE);
        if (trailer.getInt(0) != TRAILER_SIGNATURE) {
            throw new IOException("No disk image, or one that is encrypted, as in an IPSW before iOS 10: 0x" + Integer.toHexString(trailer.getInt(0)) + " at its end");
        }
        NSDictionary plist = PropertyList.parse(storage.read(trailer.getLong(216), (int) trailer.getLong(224)).array());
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
            Chunk chunk = new Chunk(type, (int) partition.getLong() * SECTOR_SIZE, partition.getLong(), (int) partition.getLong());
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

    private static ByteBuffer findPartition(NSArray partitions) throws IOException {
        for (NSObject object : partitions.getArray()) {
            NSDictionary partition = (NSDictionary) object;
            String name = partition.get("Name").toString();
            if (name.equals("Apple_APFS") || name.contains("(Apple_APFS : ") || name.contains("(" + APFS + " : ")) { // the first since iOS 14
                return ByteBuffer.wrap(((NSData) partition.get("Data")).bytes());
            }
        }
        throw new IOException("No APFS partition: " + partitions.toXMLPropertyList());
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
            int start = (int) (next - entry.getKey());
            buffer.put(getChunk(entry.getKey(), entry.getValue()), start, Math.min(buffer.remaining(), entry.getValue().size - start));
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
        switch (chunk.type) {
            case CHUNK_RAW:
                return storage.read(chunk.offset, chunk.size).array();
            case CHUNK_ZERO:
                return new byte[chunk.size];
            case CHUNK_ZLIB:
                return Packed.inflate(storage.read(chunk.offset, chunk.packedSize).array(), 0, chunk.packedSize, chunk.size, false);
            case CHUNK_LZFSE:
                return Lzfse.unpack(storage.read(chunk.offset, chunk.packedSize).array(), chunk.size);
            default:
                throw new IOException("Chunk of type 0x" + Integer.toHexString(chunk.type) + ", " + chunk.packedSize + " bytes at " + chunk.offset);
        }
    }

}
