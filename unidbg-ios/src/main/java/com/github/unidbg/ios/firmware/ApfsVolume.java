package com.github.unidbg.ios.firmware;

import com.github.unidbg.firmware.Storage;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Reads the only volume of an APFS container, as the Apple File System Reference describes it.
 */
final class ApfsVolume implements Volume {

    private static final int CONTAINER_SIGNATURE = 0x4253584e; // NXSB
    private static final int VOLUME_SIGNATURE = 0x42535041; // APSB

    private static final long INCOMPAT_CASE_INSENSITIVE = 1; // as that of an app is
    private static final long INCOMPAT_NORMALIZATION_INSENSITIVE = 8;
    private static final long INCOMPAT_SEALED_VOLUME = 0x20;

    private static final int TYPE_INODE = 3;
    private static final int TYPE_XATTR = 4;
    private static final int TYPE_FILE_EXTENT = 8;
    private static final int TYPE_DIRECTORY_RECORD = 9;

    private static final long ROOT_DIRECTORY = 2;

    private static final int XATTR_STREAM = 1;
    private static final int XATTR_EMBEDDED = 2;

    private static final int EXTENDED_FIELD_STREAM = 8;

    private static final int S_IFMT = 0xf000;
    private static final int S_IFDIR = 0x4000;
    private static final int S_IFLNK = 0xa000;
    private static final int S_IXUSR = 0100;

    private static final int UF_COMPRESSED = 0x20;

    private final DiskImage image;
    private final int blockSize;
    private final Node objectMap;
    private final Node root;
    private final Node extents; // of all files when the volume is sealed, else null
    private final long firstNode; // what the ids of nodes are relative to
    private final boolean hashedNames; // as macOS has them, but not the system of an iPhone

    private final Map<Long, Node> nodes = new HashMap<>(); // by the block
    private final Map<Long, Node> mappedNodes = new HashMap<>(); // by the id
    private final Map<Long, List<Record>> directories = new HashMap<>();

    ApfsVolume(DiskImage image) throws IOException {
        this.image = image;
        ByteBuffer first = image.read(0, 4096).order(ByteOrder.LITTLE_ENDIAN);
        checkSignature(first, CONTAINER_SIGNATURE);
        this.blockSize = first.getInt(36);
        ByteBuffer container = findContainer(first);
        long volumeId = container.getLong(184);
        if (container.getLong(192) != 0) {
            throw new IOException("The container has more than one volume");
        }
        ByteBuffer volume = readObject(getNode(readObject(container.getLong(160)).getLong(48)), volumeId);
        checkSignature(volume, VOLUME_SIGNATURE);
        long features = volume.getLong(56);
        if ((features & ~(INCOMPAT_CASE_INSENSITIVE | INCOMPAT_NORMALIZATION_INSENSITIVE | INCOMPAT_SEALED_VOLUME)) != 0) {
            throw new IOException("The volume has the features 0x" + Long.toHexString(features));
        }
        this.hashedNames = (features & (INCOMPAT_CASE_INSENSITIVE | INCOMPAT_NORMALIZATION_INSENSITIVE)) != 0;
        this.objectMap = getNode(readObject(volume.getLong(128)).getLong(48));
        this.root = getMappedNode(volume.getLong(136));
        boolean sealed = (features & INCOMPAT_SEALED_VOLUME) != 0;
        this.extents = sealed ? getNode(volume.getLong(1032)) : null;
        this.firstNode = sealed ? volume.getLong(136) : 0;
    }

    private static void checkSignature(ByteBuffer block, int signature) throws IOException {
        if (block.getInt(32) != signature) {
            throw new IOException("Signature 0x" + Integer.toHexString(block.getInt(32)) + ", not 0x" + Integer.toHexString(signature));
        }
    }

    /**
     * The first block is only a copy of the superblock: the latest one is in the area of the checkpoints.
     */
    private ByteBuffer findContainer(ByteBuffer first) throws IOException {
        ByteBuffer latest = first;
        long base = first.getLong(112);
        for (int i = 0; i < first.getInt(104); i++) {
            ByteBuffer block = readBlock(base + i);
            if (block.getInt(32) == CONTAINER_SIGNATURE && isValid(block) && block.getLong(16) > latest.getLong(16)) {
                latest = block;
            }
        }
        return latest;
    }

    private ByteBuffer readBlock(long block) throws IOException {
        return image.read(block * blockSize, blockSize).order(ByteOrder.LITTLE_ENDIAN);
    }

    private ByteBuffer readObject(long block) throws IOException {
        ByteBuffer object = readBlock(block);
        if (!isValid(object)) {
            throw new IOException("Wrong checksum of the block " + block);
        }
        return object;
    }

    /**
     * The checksum is that of Fletcher with 64 bits.
     */
    private static boolean isValid(ByteBuffer block) {
        long low = 0;
        long high = 0;
        for (int i = 8; i < block.capacity(); i += 4) {
            low += Integer.toUnsignedLong(block.getInt(i));
            high += low;
        }
        long modulus = 0xffffffffL;
        long first = modulus - (low + high) % modulus;
        long second = modulus - (low + first) % modulus;
        return block.getLong(0) == (second << 32 | first);
    }

    private Node getNode(long block) throws IOException {
        Node node = nodes.get(block);
        if (node == null) {
            node = new Node(readObject(block));
            nodes.put(block, node);
        }
        return node;
    }

    private Node getMappedNode(long id) throws IOException {
        Node node = mappedNodes.get(id);
        if (node == null) {
            node = new Node(readObject(objectMap, id));
            mappedNodes.put(id, node);
        }
        return node;
    }

    /**
     * Of a B-tree.
     */
    private static final class Node {
        private static final int ROOT = 1;
        private static final int LEAF = 2;
        private static final int FIXED_SIZE = 4;
        private static final int HEADER_SIZE = 56;
        private static final int INFO_SIZE = 40; // at the end of the root

        private final ByteBuffer block;
        private final int flags;
        private final int count;
        private final int entries;
        private final int keys;
        private final int values; // their end: they are before it

        private Node(ByteBuffer block) {
            this.block = block;
            this.flags = block.getShort(32);
            this.count = block.getInt(36);
            this.entries = HEADER_SIZE + (block.getShort(40) & 0xffff);
            this.keys = entries + (block.getShort(42) & 0xffff);
            this.values = block.capacity() - ((flags & ROOT) != 0 ? INFO_SIZE : 0);
        }

        private boolean isLeaf() {
            return (flags & LEAF) != 0;
        }

        private int getOffset(int index, boolean value) {
            int entry = (flags & FIXED_SIZE) != 0 ? entries + index * 4 + (value ? 2 : 0) : entries + index * 8 + (value ? 4 : 0);
            int offset = block.getShort(entry) & 0xffff;
            return value ? values - offset : keys + offset;
        }

        private ByteBuffer getKey(int index) {
            return slice(getOffset(index, false));
        }

        private ByteBuffer getValue(int index) {
            return slice(getOffset(index, true));
        }

        private ByteBuffer slice(int offset) {
            ByteBuffer slice = block.duplicate();
            slice.position(offset);
            return slice.slice().order(ByteOrder.LITTLE_ENDIAN);
        }
    }

    private static final int MAPPED_WITHOUT_HEADER = 8; // in a sealed volume, where another object has the hash of it

    /**
     * @param map the root of the tree of an object map
     */
    private ByteBuffer readObject(Node map, long id) throws IOException {
        Node node = map;
        while (true) {
            int index = -1;
            while (index + 1 < node.count && Long.compareUnsigned(node.getKey(index + 1).getLong(0), id) <= 0) {
                index++;
            }
            ByteBuffer value = index < 0 ? null : node.getValue(index);
            if (value == null || node.isLeaf() && node.getKey(index).getLong(0) != id) {
                throw new IOException("The object 0x" + Long.toHexString(id) + " is not in the map");
            }
            if (node.isLeaf()) {
                long block = value.getLong(8);
                return (value.getInt(0) & MAPPED_WITHOUT_HEADER) != 0 ? readBlock(block) : readObject(block);
            }
            node = getNode(value.getLong(0));
        }
    }

    private static final class Record {
        private final ByteBuffer key;
        private final ByteBuffer value;
        private Record(ByteBuffer key, ByteBuffer value) {
            this.key = key;
            this.value = value;
        }
    }

    /**
     * @return the records of the object that are of the type, in the order of their keys
     */
    private List<Record> findRecords(long id, int type) throws IOException {
        List<Record> records = new ArrayList<>();
        addRecords(root, id, type, records);
        return records;
    }

    private List<Record> findExtents(long id) throws IOException {
        if (extents == null) {
            return findRecords(id, TYPE_FILE_EXTENT);
        }
        List<Record> records = new ArrayList<>();
        addRecords(extents, id, 0, records); // they have no type there
        return records;
    }

    private static int compare(ByteBuffer key, long id, int type) {
        long value = key.getLong(0);
        int result = Long.compare(value & 0xfffffffffffffffL, id);
        return result != 0 ? result : Integer.compare((int) (value >>> 60), type);
    }

    private void addRecords(Node node, long id, int type, List<Record> records) throws IOException {
        for (int i = 0; i < node.count; i++) {
            ByteBuffer key = node.getKey(i);
            int order = compare(key, id, type);
            if (order > 0) {
                return;
            }
            if (node.isLeaf()) {
                if (order == 0) {
                    records.add(new Record(key, node.getValue(i)));
                }
            } else if (i + 1 == node.count || compare(node.getKey(i + 1), id, type) >= 0) {
                long child = node.getValue(i).getLong(0);
                addRecords(type == 0 ? getNode(child) : getMappedNode(firstNode + child), id, type, records);
            }
        }
    }

    private Inode getInode(long id) throws IOException {
        List<Record> records = findRecords(id, TYPE_INODE);
        if (records.size() != 1) {
            throw new IOException(records.size() + " inodes with the id 0x" + Long.toHexString(id));
        }
        return new Inode(id, records.get(0).value);
    }

    private String getName(Record record) {
        return hashedNames ? readString(record.key, 12, record.key.getInt(8) & 0x3ff) : readString(record.key, 10, record.key.getShort(8) & 0xffff);
    }

    /**
     * @param size with the 0 at its end
     */
    private static String readString(ByteBuffer buffer, int offset, int size) {
        byte[] name = new byte[size - 1];
        buffer.position(offset);
        buffer.get(name);
        return new String(name, StandardCharsets.UTF_8);
    }

    @Override
    public Inode getRoot() throws IOException {
        return getInode(ROOT_DIRECTORY);
    }

    /**
     * @param path from the root, whose symbolic links are followed
     * @return null when there is none
     */
    Inode find(String path) throws IOException {
        Deque<Inode> parents = new ArrayDeque<>();
        parents.push(getRoot());
        Deque<String> names = new ArrayDeque<>(Arrays.asList(path.split("/")));
        while (!names.isEmpty()) {
            String name = names.pop();
            if (name.isEmpty() || name.equals(".")) {
                continue;
            }
            if (name.equals("..")) {
                parents.pop();
                continue;
            }
            Inode file = parents.element().getEntry(name);
            if (file == null) {
                return null;
            }
            if (!file.isLink()) {
                parents.push(file);
                continue;
            }
            String target = file.readLink();
            if (target.startsWith("/")) {
                parents = new ArrayDeque<>(Collections.singleton(parents.getLast()));
            }
            List<String> parts = Arrays.asList(target.split("/"));
            Collections.reverse(parts);
            parts.forEach(names::push);
        }
        return parents.element();
    }

    private static long getStreamSize(ByteBuffer value) {
        int count = value.getShort(92);
        int data = 96 + count * 4;
        for (int i = 0; i < count; i++) {
            if (value.get(96 + i * 4) == EXTENDED_FIELD_STREAM) {
                return value.getLong(data);
            }
            data += (value.getShort(98 + i * 4) + 7) & ~7;
        }
        return 0;
    }

    final class Inode implements VolumeFile {

        private final long id;
        private final long streamId;
        private final int mode;
        private final int flags;
        private final long streamSize;

        private Inode(long id, ByteBuffer value) {
            this.id = id;
            this.streamId = value.getLong(8);
            this.flags = value.getInt(68);
            this.mode = value.getShort(80) & 0xffff;
            this.streamSize = getStreamSize(value);
        }

        @Override
        public boolean isDirectory() {
            return (mode & S_IFMT) == S_IFDIR;
        }

        @Override
        public boolean isLink() {
            return (mode & S_IFMT) == S_IFLNK;
        }

        @Override
        public boolean isExecutable() {
            return (mode & S_IXUSR) != 0;
        }

        @Override
        public boolean isCompressed() {
            return (flags & UF_COMPRESSED) != 0;
        }

        private List<Record> getEntries() throws IOException {
            List<Record> entries = directories.get(id);
            if (entries == null) {
                entries = findRecords(id, TYPE_DIRECTORY_RECORD);
                directories.put(id, entries);
            }
            return entries;
        }

        @Override
        public List<String> list() throws IOException {
            List<String> names = new ArrayList<>();
            for (Record record : getEntries()) {
                names.add(getName(record));
            }
            return names;
        }

        @Override
        public Inode getEntry(String name) throws IOException {
            for (Record record : getEntries()) {
                if (getName(record).equals(name)) {
                    return getInode(record.value.getLong(0));
                }
            }
            return null;
        }

        @Override
        public String readLink() throws IOException {
            ByteBuffer value = findAttribute("com.apple.fs.symlink");
            return readString(Objects.requireNonNull(value), 4, value.getShort(2) & 0xffff);
        }

        /**
         * @return its value, which has the flags and the size first, or null
         */
        private ByteBuffer findAttribute(String name) throws IOException {
            for (Record record : findRecords(id, TYPE_XATTR)) {
                if (readString(record.key, 10, record.key.getShort(8) & 0xffff).equals(name)) {
                    boolean stream = name.equals(CompressedFile.RESOURCE_FORK);
                    int flags = record.value.getShort(0);
                    if ((flags & (XATTR_STREAM | XATTR_EMBEDDED)) != (stream ? XATTR_STREAM : XATTR_EMBEDDED)) {
                        throw new IOException("The attribute " + name + " of the inode 0x" + Long.toHexString(id) + " has the flags 0x" + Integer.toHexString(flags));
                    }
                    return record.value;
                }
            }
            return null;
        }

        private CompressedFile getCompressedFile() throws IOException {
            return new CompressedFile(Objects.requireNonNull(findAttribute(CompressedFile.ATTRIBUTE)));
        }

        private Stream openStream() throws IOException {
            return new Stream(streamId, streamSize);
        }

        /**
         * @return null when it has none, as a small file is packed into the attribute
         */
        private Stream openResourceFork() throws IOException {
            ByteBuffer value = findAttribute(CompressedFile.RESOURCE_FORK);
            return value == null ? null : new Stream(value.getLong(4), value.getLong(12));
        }

        @Override
        public long getSize() throws IOException {
            return isCompressed() ? getCompressedFile().getSize() : streamSize;
        }

        @Override
        @SuppressWarnings("resource")
        public long plan(long from) throws IOException {
            Stream stream = isCompressed() ? openResourceFork() : openStream();
            if (stream == null) {
                return 0;
            }
            stream.plan(from);
            return stream.getPosition();
        }

        @Override
        @SuppressWarnings("resource")
        public void write(long from, OutputStream out, Runnable onRead) throws IOException {
            if (isCompressed()) {
                getCompressedFile().write(openResourceFork(), out, onRead);
            } else {
                openStream().write(from, out, onRead);
            }
        }
    }

    /**
     * The content of a file or of a large attribute.
     */
    private final class Stream implements Storage {

        private static final int PART_SIZE = 1 << 20;

        private final long size;
        /** By the offset that each one is for. */
        private final TreeMap<Long, Extent> extents = new TreeMap<>();

        private Stream(long id, long size) throws IOException {
            this.size = size;
            long end = 0;
            for (Record extent : findExtents(id)) {
                long block = extent.value.getLong(8);
                if (extent.key.getLong(8) != end || block == 0) {
                    throw new IOException("An extent of the stream 0x" + Long.toHexString(id) + " is for " + extent.key.getLong(8) + " at the block " + block + ", not for " + end);
                }
                long length = Math.min(size - end, extent.value.getLong(0) & 0xffffffffffffffL);
                extents.put(end, new Extent(block * blockSize, length));
                end += length;
            }
            if (end != size) {
                throw new IOException("The stream 0x" + Long.toHexString(id) + " has " + end + " of " + size + " bytes");
            }
        }

        private long getPosition() {
            return extents.isEmpty() ? 0 : extents.firstEntry().getValue().position;
        }

        private void plan(long from) {
            extents.forEach((start, extent) -> {
                long skipped = Math.max(0, from - start);
                if (skipped < extent.length) {
                    image.plan(extent.position + skipped, extent.length - skipped);
                }
            });
        }

        @Override
        public long getLength() {
            return size;
        }

        @Override
        public ByteBuffer read(long position, int length) throws IOException {
            ByteBuffer buffer = ByteBuffer.allocate(length);
            while (buffer.hasRemaining()) {
                long next = position + buffer.position();
                Map.Entry<Long, Extent> entry = extents.floorEntry(next);
                long skipped = next - entry.getKey();
                buffer.put(image.read(entry.getValue().position + skipped, (int) Math.min(buffer.remaining(), entry.getValue().length - skipped)));
            }
            buffer.flip();
            return buffer;
        }

        private void write(long from, OutputStream out, Runnable onRead) throws IOException {
            for (long position = from; position < size; position += PART_SIZE) {
                out.write(read(position, (int) Math.min(PART_SIZE, size - position)).array());
                onRead.run();
            }
        }

        @Override
        public void close() {
        }
    }

    private static final class Extent {
        private final long position; // in the image
        private final long length;
        private Extent(long position, long length) {
            this.position = position;
            this.length = length;
        }
    }

}
