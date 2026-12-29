package com.github.unidbg.art;

import com.github.unidbg.firmware.Storage;
import org.apache.commons.codec.binary.Hex;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeMap;

/**
 * Reads a partition of a system image, or the content of a module, with the file system of Linux: only as the tools of Android make it.
 */
final class Ext4Volume {

    private static final int SUPER_BLOCK = 1024;
    private static final int SUPER_BLOCK_SIZE = 1024;
    private static final int SIGNATURE = 0xef53;

    private static final int INCOMPAT_FILE_TYPE = 2; // an entry of a directory tells it
    private static final int INCOMPAT_EXTENTS = 0x40;

    private static final int GROUP_SIZE = 32; // of what describes one
    private static final int ROOT = 2;

    private static final int TYPE_MASK = 0xf000, TYPE_DIRECTORY = 0x4000, TYPE_FILE = 0x8000, TYPE_LINK = 0xa000;
    private static final int FLAG_EXTENTS = 0x80000;

    private static final int EXTENT_SIGNATURE = 0xf30a;
    private static final int EXTENT_SIZE = 12;
    private static final int MAX_EXTENT_BLOCKS = 0x8000; // more of them mean that the content is zero, whatever is there
    private static final int CONTENT_OFFSET = 40, CONTENT_SIZE = 60; // of the extents in an inode, or of the target of a link

    private final Storage storage;
    private final int blockSize;
    private final int inodesPerGroup;
    private final int inodeSize;
    private final long groups;

    Ext4Volume(Storage storage) throws IOException {
        this.storage = storage;
        ByteBuffer header = read(SUPER_BLOCK, SUPER_BLOCK_SIZE);
        int signature = header.getShort(56) & 0xffff, incompatible = header.getInt(96);
        if (signature != SIGNATURE || incompatible != (INCOMPAT_FILE_TYPE | INCOMPAT_EXTENTS)) {
            throw new IOException("Not the ext4 of a system image: signature 0x" + Integer.toHexString(signature) + ", features 0x" + Integer.toHexString(incompatible) + " in " + storage);
        }
        this.blockSize = SUPER_BLOCK_SIZE << header.getInt(24);
        this.inodesPerGroup = header.getInt(40);
        this.inodeSize = header.getShort(88) & 0xffff;
        this.groups = (header.getInt(20) + 1L) * blockSize; // behind the block that has this header
    }

    private ByteBuffer read(long position, int length) throws IOException {
        return storage.read(position, length).order(ByteOrder.LITTLE_ENDIAN);
    }

    static final class Inode {
        private final int number;
        private final int mode;
        private final long size;
        private final ByteBuffer data;
        private Inode(int number, ByteBuffer data) throws IOException {
            this.number = number;
            this.mode = data.getShort(0) & 0xffff;
            this.size = Integer.toUnsignedLong(data.getInt(4)) | (long) data.getInt(108) << 32;
            this.data = data;
            int type = mode & TYPE_MASK;
            if (type != TYPE_DIRECTORY && type != TYPE_FILE && type != TYPE_LINK) {
                throw new IOException("Inode " + number + " has the mode 0" + Integer.toOctalString(mode) + ": " + Hex.encodeHexString(data.array()));
            }
        }
        boolean isDirectory() {
            return (mode & TYPE_MASK) == TYPE_DIRECTORY;
        }
        boolean isLink() {
            return (mode & TYPE_MASK) == TYPE_LINK;
        }
        long getSize() {
            return size;
        }
        private ByteBuffer getContent() {
            data.position(CONTENT_OFFSET);
            ByteBuffer content = data.slice().order(ByteOrder.LITTLE_ENDIAN);
            content.limit(CONTENT_SIZE);
            return content;
        }
    }

    private Inode readInode(int number) throws IOException {
        int index = (number - 1) % inodesPerGroup;
        long table = Integer.toUnsignedLong(read(groups + (long) (number - 1) / inodesPerGroup * GROUP_SIZE, GROUP_SIZE).getInt(8));
        return new Inode(number, read(table * blockSize + (long) index * inodeSize, inodeSize));
    }

    Inode getRoot() throws IOException {
        return readInode(ROOT);
    }

    /**
     * @param path without a / at its start. A link is not followed.
     * @return null when there is none
     */
    Inode find(String path) throws IOException {
        Inode inode = getRoot();
        for (String name : path.split("/")) {
            inode = list(inode).get(name);
            if (inode == null) {
                return null;
            }
        }
        return inode;
    }

    /**
     * @return what the directory has, by the names
     */
    Map<String, Inode> list(Inode directory) throws IOException {
        Map<String, Inode> files = new LinkedHashMap<>();
        ByteBuffer content = open(directory).read(0, (int) directory.size).order(ByteOrder.LITTLE_ENDIAN);
        for (int start = 0; start < content.capacity(); start += content.getShort(start + 4) & 0xffff) {
            int number = content.getInt(start);
            if (number == 0) { // nothing, or the index of a large directory, which is not needed to read all of it
                continue;
            }
            byte[] name = new byte[content.get(start + 6) & 0xff];
            content.position(start + 8);
            content.get(name);
            String text = new String(name, StandardCharsets.UTF_8);
            if (!text.equals(".") && !text.equals("..")) {
                files.put(text, readInode(number));
            }
        }
        return files;
    }

    String readLink(Inode link) throws IOException {
        ByteBuffer target = (link.data.getInt(32) & FLAG_EXTENTS) == 0 ? link.getContent() : open(link).read(0, (int) link.size);
        byte[] text = new byte[(int) link.size];
        target.get(text);
        return new String(text, StandardCharsets.UTF_8);
    }

    Storage open(Inode file) throws IOException {
        if ((file.data.getInt(32) & FLAG_EXTENTS) == 0) {
            throw new IOException("Inode " + file.number + " has no extents: " + Hex.encodeHexString(file.data.array()));
        }
        TreeMap<Long, Extent> extents = new TreeMap<>();
        addExtents(file.getContent(), extents);
        return new Content(file, extents);
    }

    private static final class Extent {
        private final long start;
        private final int size;
        private Extent(long start, int size) {
            this.start = start;
            this.size = size;
        }
    }

    /**
     * @param extents by their position in the file
     */
    private void addExtents(ByteBuffer node, TreeMap<Long, Extent> extents) throws IOException {
        int signature = node.getShort(0) & 0xffff, depth = node.getShort(6);
        if (signature != EXTENT_SIGNATURE) {
            throw new IOException("No extents: 0x" + Integer.toHexString(signature));
        }
        for (int i = 1; i <= node.getShort(2); i++) {
            int offset = i * EXTENT_SIZE;
            long position = Integer.toUnsignedLong(node.getInt(offset)) * blockSize;
            if (depth > 0) {
                addExtents(read(getBlock(node, offset + 4, offset + 8), blockSize), extents);
            } else {
                int blocks = node.getShort(offset + 4) & 0xffff;
                if (blocks > MAX_EXTENT_BLOCKS) {
                    throw new IOException("Extent that was never written: " + Hex.encodeHexString(node.array()));
                }
                extents.put(position, new Extent(getBlock(node, offset + 8, offset + 6), blocks * blockSize));
            }
        }
    }

    private long getBlock(ByteBuffer node, int low, int high) {
        return (Integer.toUnsignedLong(node.getInt(low)) | (node.getShort(high) & 0xffffL) << 32) * blockSize;
    }

    private final class Content implements Storage {

        private final Inode file;
        private final TreeMap<Long, Extent> extents;

        private Content(Inode file, TreeMap<Long, Extent> extents) {
            this.file = file;
            this.extents = extents;
        }

        @Override
        public long getLength() {
            return file.size;
        }

        @Override
        public ByteBuffer read(long position, int length) throws IOException {
            ByteBuffer buffer = ByteBuffer.allocate(length); // what no extent has is zero
            for (Map.Entry<Long, Extent> entry : extents.headMap(position + length).entrySet()) {
                Extent extent = entry.getValue();
                long start = Math.max(position, entry.getKey()), end = Math.min(position + length, entry.getKey() + extent.size);
                if (start < end) {
                    buffer.position((int) (start - position));
                    buffer.put(storage.read(extent.start + start - entry.getKey(), (int) (end - start)));
                }
            }
            buffer.clear();
            return buffer;
        }

        @Override
        public void close() {
        }

        @Override
        public String toString() {
            return "inode " + file.number + " of " + storage;
        }

    }

}
