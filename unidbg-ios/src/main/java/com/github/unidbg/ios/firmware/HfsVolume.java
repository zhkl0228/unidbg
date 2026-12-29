package com.github.unidbg.ios.firmware;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Reads an HFS Plus volume, as the technical note TN1150 of Apple describes it.
 */
final class HfsVolume implements Volume {

    static final int HEADER_OFFSET = 1024;
    static final List<String> SIGNATURES = Arrays.asList("H+", "HX"); // the names of the second one are case-sensitive

    private static final int HEADER_SIZE = 512;

    private static final int LEAF = -1;
    private static final int NODE_DESCRIPTOR_SIZE = 14;

    private static final int FOLDER = 1;
    private static final int FILE = 2;
    private static final int FOLDER_THREAD = 3;
    private static final int FILE_THREAD = 4;

    private static final int ROOT_DIRECTORY = 2;

    private static final int S_IFMT = 0xf000;
    private static final int S_IFLNK = 0xa000;

    private static final int UF_COMPRESSED = 0x20;

    private static final int HARD_LINK = 0x686c6e6b; // hlnk
    private static final String HARD_LINKS = "\0\0\0\0HFS+ Private Data"; // the directory with the files that have more than one name

    private static final int EXTENTS = 8; // of a file. More are in a tree of their own
    private static final int PART_SIZE = 1 << 20;

    private final DiskImage image;
    private final int blockSize;
    private final Map<Integer, Map<String, Entry>> directories = new HashMap<>(); // by the id

    HfsVolume(DiskImage image) throws IOException {
        this.image = image;
        ByteBuffer header = image.read(HEADER_OFFSET, HEADER_SIZE);
        this.blockSize = header.getInt(40);
        readCatalog(new Fork(header, 272));
    }

    /**
     * All the files are in the leaves of the tree, each of which has the number of the next one.
     */
    private void readCatalog(Fork catalog) throws IOException {
        ByteBuffer header = catalog.read(NODE_DESCRIPTOR_SIZE, 20);
        int nodeSize = header.getShort(18) & 0xffff;
        int next = header.getInt(10);
        while (next != 0) {
            ByteBuffer node = catalog.read((long) next * nodeSize, nodeSize);
            if (node.get(8) != LEAF) {
                throw new IOException("The node " + next + " of the catalog is of the kind " + node.get(8));
            }
            int count = node.getShort(10);
            for (int i = 1; i <= count; i++) {
                readRecord(node, node.getShort(nodeSize - i * 2) & 0xffff);
            }
            next = node.getInt(0);
        }
    }

    private void readRecord(ByteBuffer node, int key) throws IOException {
        int record = key + 2 + node.getShort(key);
        int type = node.getShort(record);
        switch (type) {
            case FOLDER:
            case FILE: {
                byte[] name = new byte[node.getShort(key + 6) * 2];
                node.position(key + 8);
                node.get(name);
                node.position(record);
                directories.computeIfAbsent(node.getInt(key + 2), _parent -> new LinkedHashMap<>())
                        .put(new String(name, StandardCharsets.UTF_16BE).replace('/', ':'), new Entry(type, node.slice())); // as macOS shows it
                break;
            }
            case FOLDER_THREAD:
            case FILE_THREAD: // which name an id has
                break;
            default:
                throw new IOException("Record of the type " + type + " in the catalog");
        }
    }

    @Override
    public VolumeFile getRoot() {
        return directories.get(1).values().iterator().next(); // the name of the root directory is that of the volume
    }

    private final class Entry implements VolumeFile {

        private final int type;
        private final ByteBuffer record;
        private final int id;
        private final int mode;

        private Entry(int type, ByteBuffer record) {
            this.type = type;
            this.record = record;
            this.id = record.getInt(8);
            this.mode = record.getShort(42) & 0xffff;
        }

        @Override
        public boolean isDirectory() {
            return type == FOLDER;
        }

        @Override
        public boolean isLink() {
            return (mode & S_IFMT) == S_IFLNK;
        }

        @Override
        public boolean isExecutable() {
            return (mode & 0100) != 0;
        }

        @Override
        public boolean isCompressed() {
            return type == FILE && (record.get(41) & UF_COMPRESSED) != 0;
        }

        private Map<String, Entry> getEntries() {
            return directories.getOrDefault(id, new HashMap<>());
        }

        @Override
        public List<String> list() {
            return new ArrayList<>(getEntries().keySet());
        }

        @Override
        public VolumeFile getEntry(String name) {
            Entry entry = getEntries().get(name);
            if (entry != null && entry.type == FILE && entry.record.getInt(48) == HARD_LINK) {
                return Objects.requireNonNull(directories.get(ROOT_DIRECTORY).get(HARD_LINKS).getEntry("iNode" + entry.record.getInt(44)));
            }
            return entry;
        }

        private Fork open() throws IOException {
            if (isCompressed()) {
                throw new IOException("Compressed file 0x" + Integer.toHexString(id) + " on an HFS Plus volume");
            }
            return new Fork(record, 88);
        }

        @Override
        public String readLink() throws IOException {
            Fork fork = open();
            return StandardCharsets.UTF_8.decode(fork.read(0, (int) fork.size)).toString();
        }

        @Override
        public long getSize() throws IOException {
            return open().size;
        }

        @Override
        public long plan(long from) throws IOException {
            return open().plan(from);
        }

        @Override
        public void write(long from, OutputStream out, Runnable onRead) throws IOException {
            open().write(from, out, onRead);
        }
    }

    /**
     * The content of a file.
     */
    private final class Fork {

        private final long size;
        private final long[] starts = new long[EXTENTS]; // in the volume
        private final long[] lengths = new long[EXTENTS];

        private Fork(ByteBuffer data, int offset) throws IOException {
            this.size = data.getLong(offset);
            int blocks = data.getInt(offset + 12);
            for (int i = 0; i < EXTENTS; i++) {
                int count = data.getInt(offset + 20 + i * 8);
                starts[i] = (data.getInt(offset + 16 + i * 8) & 0xffffffffL) * blockSize;
                lengths[i] = (long) count * blockSize;
                blocks -= count;
            }
            if (blocks != 0) {
                throw new IOException("A file with " + size + " bytes has " + blocks + " blocks more than its first " + EXTENTS + " extents");
            }
        }

        private ByteBuffer read(long position, int length) throws IOException {
            ByteBuffer buffer = ByteBuffer.allocate(length);
            for (int i = 0; buffer.hasRemaining(); i++) {
                if (position < lengths[i]) {
                    int count = (int) Math.min(buffer.remaining(), lengths[i] - position);
                    buffer.put(image.read(starts[i] + position, count));
                    position += count;
                }
                position -= lengths[i];
            }
            buffer.flip();
            return buffer;
        }

        private long plan(long from) {
            long skipped = from;
            long remaining = size - from;
            for (int i = 0; remaining > 0; i++) {
                if (skipped < lengths[i]) {
                    long count = Math.min(remaining, lengths[i] - skipped);
                    image.plan(starts[i] + skipped, count);
                    remaining -= count;
                    skipped += count;
                }
                skipped -= lengths[i];
            }
            return starts[0];
        }

        private void write(long from, OutputStream out, Runnable onRead) throws IOException {
            for (long position = from; position < size; position += PART_SIZE) {
                out.write(read(position, (int) Math.min(PART_SIZE, size - position)).array());
                onRead.run();
            }
        }
    }

}
