package com.github.unidbg.art;

import com.github.unidbg.firmware.Storage;
import com.github.unidbg.firmware.StoragePart;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

/**
 * The disk of an emulator with the system: it has a table of partitions (GPT), of which the one that is named super has those of Android,
 * as liblp describes them.
 */
final class EmulatorDisk {

    private static final int SECTOR_SIZE = 512;

    private static final long TABLE_SIGNATURE = 0x5452415020494645L; // EFI PART

    private static final int GEOMETRY_OFFSET = 4096, GEOMETRY_SIZE = 4096; // there are two of them
    private static final int GEOMETRY_SIGNATURE = 0x616c4467;
    private static final int METADATA_SIGNATURE = 0x414c5030;
    private static final int METADATA_HEADER_SIZE = 128;
    private static final int PARTITION_NAME_SIZE = 36;
    private static final int LINEAR = 0; // the type of an extent whose content is in the partition super

    private final Storage storage;

    EmulatorDisk(Storage storage) {
        this.storage = storage;
    }

    private ByteBuffer read(long position, int length) throws IOException {
        return storage.read(position, length).order(ByteOrder.LITTLE_ENDIAN);
    }

    private static String getName(ByteBuffer entry, int offset, int size, Charset charset) {
        byte[] name = new byte[size];
        entry.position(offset);
        entry.get(name);
        String text = new String(name, charset);
        return text.substring(0, text.indexOf('\0'));
    }

    private long findSuper() throws IOException {
        ByteBuffer header = read(SECTOR_SIZE, SECTOR_SIZE);
        if (header.getLong(0) != TABLE_SIGNATURE) {
            throw new IOException("No table of partitions: 0x" + Long.toHexString(header.getLong(0)) + " in " + storage);
        }
        int size = header.getInt(84);
        for (int i = 0; i < header.getInt(80); i++) {
            ByteBuffer entry = read(header.getLong(72) * SECTOR_SIZE + (long) i * size, size);
            if (getName(entry, 56, 72, StandardCharsets.UTF_16LE).equals("super")) {
                return entry.getLong(32) * SECTOR_SIZE;
            }
        }
        throw new IOException("No partition super in " + storage);
    }

    private static void check(ByteBuffer header, int signature) throws IOException {
        if (header.getInt(0) != signature) {
            throw new IOException("0x" + Integer.toHexString(header.getInt(0)) + " in the partition super, not 0x" + Integer.toHexString(signature));
        }
    }

    /**
     * @param name such as system
     */
    Storage openPartition(String name) throws IOException {
        long start = findSuper();
        check(read(start + GEOMETRY_OFFSET, 4), GEOMETRY_SIGNATURE);
        long metadata = start + GEOMETRY_OFFSET + 2 * GEOMETRY_SIZE;
        ByteBuffer header = read(metadata, METADATA_HEADER_SIZE);
        check(header, METADATA_SIGNATURE);
        long tables = metadata + header.getInt(8);
        for (int i = 0; i < header.getInt(84); i++) {
            ByteBuffer partition = read(tables + header.getInt(80) + (long) i * header.getInt(88), header.getInt(88));
            if (getName(partition, 0, PARTITION_NAME_SIZE, StandardCharsets.US_ASCII).equals(name)) {
                ByteBuffer extent = read(tables + header.getInt(92) + (long) partition.getInt(40) * header.getInt(100), header.getInt(100));
                if (partition.getInt(44) != 1 || extent.getInt(8) != LINEAR) {
                    throw new IOException("Partition " + name + " has " + partition.getInt(44) + " extents, the first of the type " + extent.getInt(8));
                }
                return new StoragePart(storage, start + extent.getLong(12) * SECTOR_SIZE, extent.getLong(0) * SECTOR_SIZE);
            }
        }
        throw new IOException("No partition " + name + " in " + storage);
    }

}
