package com.github.unidbg.ios.firmware;

import com.github.unidbg.firmware.Packed;
import com.github.unidbg.firmware.Storage;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * A file that the file system has packed (decmpfs): into an attribute when it is small, or into the resource fork.
 */
final class CompressedFile {

    static final String ATTRIBUTE = "com.apple.decmpfs";
    static final String RESOURCE_FORK = "com.apple.ResourceFork";

    private static final int SIGNATURE = 0x636d7066; // fpmc
    private static final int HEADER_SIZE = 16;

    private static final int ZLIB_ATTRIBUTE = 3;
    private static final int ZLIB_RESOURCE_FORK = 4;
    private static final int RAW_ATTRIBUTE = 9; // since iOS 14, for what zlib does not make smaller too
    private static final int LZBITMAP_RESOURCE_FORK = 14; // since iOS 16

    private static final int BLOCK_SIZE = 0x10000;
    private static final byte NOT_PACKED = (byte) 0xff; // before a block that would not get smaller
    private static final byte RAW = (byte) 0xcc; // before the content of a RAW_ATTRIBUTE

    private final byte[] packed; // of the attribute
    private final int type;
    private final long size;

    /**
     * @param value of the attribute, with its flags and size first
     */
    CompressedFile(ByteBuffer value) throws IOException {
        value.position(4);
        ByteBuffer header = value.slice().order(ByteOrder.LITTLE_ENDIAN);
        if (header.getInt(0) != SIGNATURE) {
            throw new IOException("Compressed file with the signature 0x" + Integer.toHexString(header.getInt(0)));
        }
        this.type = header.getInt(4);
        this.size = header.getLong(8);
        this.packed = new byte[(value.getShort(2) & 0xffff) - HEADER_SIZE];
        header.position(HEADER_SIZE);
        header.get(packed);
    }

    long getSize() {
        return size;
    }

    /**
     * @param resourceFork null when the content is in the attribute
     * @param onRead       is called after each block
     */
    void write(Storage resourceFork, OutputStream out, Runnable onRead) throws IOException {
        switch (type) {
            case ZLIB_ATTRIBUTE:
                writeBlock(packed, (int) size, out);
                break;
            case ZLIB_RESOURCE_FORK:
                writeBlocks(resourceFork, out, onRead);
                break;
            case LZBITMAP_RESOURCE_FORK:
                writeLzbitmapBlocks(resourceFork, out, onRead);
                break;
            case RAW_ATTRIBUTE:
                if (packed[0] != RAW || packed.length != size + 1) {
                    throw new IOException("Raw file of " + size + " bytes with " + packed.length + " that begin with 0x" + Integer.toHexString(packed[0] & 0xff));
                }
                out.write(packed, 1, (int) size);
                break;
            default:
                throw new IOException("Compressed file of type " + type + " with " + size + " bytes");
        }
    }

    private int getBlockCount() {
        return (int) ((size + BLOCK_SIZE - 1) / BLOCK_SIZE);
    }

    /**
     * There is no resource in this fork: it begins with where each block is, and where the last one ends.
     */
    private void writeLzbitmapBlocks(Storage fork, OutputStream out, Runnable onRead) throws IOException {
        int count = getBlockCount();
        ByteBuffer offsets = fork.read(0, (count + 1) * 4).order(ByteOrder.LITTLE_ENDIAN);
        if (offsets.getInt(0) != (count + 1) * 4 || offsets.getInt(count * 4) != fork.getLength()) {
            throw new IOException("Compressed file of " + size + " bytes has blocks from " + offsets.getInt(0) + " to " + offsets.getInt(count * 4) + " of " + fork.getLength());
        }
        for (int i = 0; i < count; i++) {
            int offset = offsets.getInt(i * 4);
            writeBlock(fork.read(offset, offsets.getInt(i * 4 + 4) - offset).array(), getBlockSize(i), out);
            onRead.run();
        }
    }

    private int getBlockSize(int index) {
        return (int) Math.min(BLOCK_SIZE, size - (long) index * BLOCK_SIZE);
    }

    private void writeBlocks(Storage fork, OutputStream out, Runnable onRead) throws IOException {
        int start = fork.read(0, 4).getInt() + 4; // of the resource, after its size
        int count = fork.read(start, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
        if (count != getBlockCount()) {
            throw new IOException("Compressed file of " + size + " bytes has " + count + " blocks");
        }
        ByteBuffer blocks = fork.read(start + 4, count * 8).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < count; i++) {
            writeBlock(fork.read(start + blocks.getInt(i * 8), blocks.getInt(i * 8 + 4)).array(), getBlockSize(i), out);
            onRead.run();
        }
    }

    private void writeBlock(byte[] data, int size, OutputStream out) throws IOException {
        if (data[0] == NOT_PACKED && data.length == size + 1) {
            out.write(data, 1, size);
        } else {
            out.write(type == LZBITMAP_RESOURCE_FORK ? Lzbitmap.decode(data, size) : Packed.inflate(data, 0, data.length, size, false));
        }
    }

}
