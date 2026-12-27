package com.github.unidbg.ios;

import com.github.unidbg.Utils;
import com.github.unidbg.arm.backend.Backend;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The dyld shared cache of a device: the libraries of its system in one file, each at its own address and bound to the others
 * already. This reads those of iOS 7 to 12, a single file for arm64 whose pointers are described by slide info of version 1 or 2.
 */
final class DyldSharedCache {

    static final String PATH = "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64";
    private static final String MAGIC = "dyld_v1   arm64";

    static final class Mapping {
        final long address;
        final long size;
        final int offset;
        final int prot;

        Mapping(ByteBuffer header, int position) {
            this.address = header.getLong(position);
            this.size = header.getLong(position + 8);
            this.offset = Math.toIntExact(header.getLong(position + 16));
            this.prot = header.getInt(position + 28);
        }

        boolean contains(long address) {
            return address >= this.address && address < this.address + size;
        }
    }

    private final ByteBuffer buffer;
    /** Of the code, the data and the symbols, in this order. */
    final List<Mapping> mappings = new ArrayList<>(3);
    private final Map<String, SharedCacheImage> images = new LinkedHashMap<>();
    private final int slideInfo; // where it is in the file
    private final long deltaMask, valueAdd;

    DyldSharedCache(File file) throws IOException {
        buffer = Utils.mapBuffer(file).order(ByteOrder.LITTLE_ENDIAN);
        String magic = readString(0);
        if (!MAGIC.equals(magic)) {
            throw new UnsupportedOperationException("The dyld shared cache " + file + " is of another kind: " + magic);
        }
        int mappingOffset = buffer.getInt(0x10), mappingCount = buffer.getInt(0x14);
        for (int i = 0; i < mappingCount; i++) {
            mappings.add(new Mapping(buffer, mappingOffset + i * 32));
        }
        int imagesOffset = buffer.getInt(0x18), imagesCount = buffer.getInt(0x1c);
        for (int i = 0; i < imagesCount; i++) {
            int image = imagesOffset + i * 32;
            long address = buffer.getLong(image);
            String path = readString(buffer.getInt(image + 24));
            images.put(path, new SharedCacheImage(this, path, address));
        }
        slideInfo = Math.toIntExact(buffer.getLong(0x38));
        int version = buffer.getInt(slideInfo);
        switch (version) {
            case 1: // up to iOS 9 it only tells where the pointers are, which are as they are used
                deltaMask = 0;
                valueAdd = 0;
                break;
            case 2:
                deltaMask = buffer.getLong(slideInfo + 24);
                valueAdd = buffer.getLong(slideInfo + 32);
                break;
            default:
                throw new UnsupportedOperationException("slide info of version " + version);
        }
    }

    private String readString(int offset) {
        int end = offset;
        while (buffer.get(end) != 0) {
            end++;
        }
        byte[] string = new byte[end - offset];
        ByteBuffer bytes = buffer.duplicate();
        bytes.position(offset);
        bytes.get(string);
        return new String(string, StandardCharsets.UTF_8);
    }

    byte[] getUUID() {
        byte[] uuid = new byte[16];
        ByteBuffer bytes = buffer.duplicate();
        bytes.position(0x58);
        bytes.get(uuid);
        return uuid;
    }

    /**
     * @return null when the cache has none with this path
     */
    SharedCacheImage getImage(String path) {
        return images.get(path);
    }

    /**
     * The images have only the symbols that they export. The other ones are at the end of the file.
     *
     * @return the addresses of the functions and the data that the image does not export
     */
    Map<String, Long> getLocalSymbols(SharedCacheImage image) {
        int info = Math.toIntExact(buffer.getLong(0x48)); // dyld_cache_local_symbols_info
        int symbols = info + buffer.getInt(info), strings = info + buffer.getInt(info + 8), entries = info + buffer.getInt(info + 16);
        int imageOffset = getOffset(image.address);
        for (int entry = entries; entry < entries + buffer.getInt(info + 20) * 12; entry += 12) {
            if (buffer.getInt(entry) == imageOffset) {
                Map<String, Long> addresses = new HashMap<>();
                int first = symbols + buffer.getInt(entry + 4) * NLIST_SIZE;
                for (int symbol = first; symbol < first + buffer.getInt(entry + 8) * NLIST_SIZE; symbol += NLIST_SIZE) {
                    addresses.put(readString(strings + buffer.getInt(symbol)), buffer.getLong(symbol + 8));
                }
                return addresses;
            }
        }
        throw new IllegalArgumentException(image.getPath() + " has no local symbols");
    }

    private static final int NLIST_SIZE = 16;

    boolean contains(long address) {
        return mappings.stream().anyMatch(mapping -> mapping.contains(address));
    }

    /**
     * @return the file, from the address on: where a load command tells of an offset, it is one in this file
     */
    ByteBuffer getBuffer(long address) {
        ByteBuffer buffer = this.buffer.duplicate();
        buffer.position(getOffset(address));
        return buffer;
    }

    int getOffset(long address) {
        for (Mapping mapping : mappings) {
            if (mapping.contains(address)) {
                return (int) (mapping.offset + address - mapping.address);
            }
        }
        throw new IllegalArgumentException("0x" + Long.toHexString(address) + " is not in the dyld shared cache");
    }

    /**
     * Writes the content of the mappings, which have to be mapped already.
     */
    void write(Backend backend) {
        for (Mapping mapping : mappings) {
            byte[] content = new byte[1 << 24];
            for (long offset = 0; offset < mapping.size; offset += content.length) {
                if (mapping.size - offset < content.length) {
                    content = new byte[(int) (mapping.size - offset)];
                }
                ByteBuffer source = buffer.duplicate();
                source.position((int) (mapping.offset + offset));
                source.get(content);
                if (deltaMask != 0 && mapping == mappings.get(1)) {
                    decodePointers(ByteBuffer.wrap(content).order(ByteOrder.LITTLE_ENDIAN), offset);
                }
                backend.mem_write(mapping.address + offset, content);
            }
        }
    }

    private static final int DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE = 0x4000;
    private static final int DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA = 0x8000;

    /**
     * The pointers of a page are a chain: some bits of each have the distance to the next one, in words of four bytes.
     *
     * @param data   whole pages
     * @param offset of them in the mapping
     */
    private void decodePointers(ByteBuffer data, long offset) {
        int pageSize = buffer.getInt(slideInfo + 4);
        int pageStarts = slideInfo + buffer.getInt(slideInfo + 8);
        int deltaShift = Long.numberOfTrailingZeros(deltaMask) - 2;
        int firstPage = (int) (offset / pageSize);
        for (int page = 0; page < data.capacity() / pageSize; page++) {
            int start = buffer.getShort(pageStarts + (firstPage + page) * 2) & 0xffff;
            if (start == DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE) {
                continue;
            }
            if ((start & DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA) != 0) {
                throw new UnsupportedOperationException("page " + (firstPage + page) + " has more than one chain: 0x" + Integer.toHexString(start));
            }
            int position = page * pageSize + start * 4;
            long delta;
            do {
                long raw = data.getLong(position);
                delta = (raw & deltaMask) >>> deltaShift;
                data.putLong(position, decodePointer(raw));
                position += (int) delta;
            } while (delta != 0);
        }
    }

    /**
     * The cache is always where it was made for, so there is no slide to add.
     *
     * @param raw a pointer as the file has it
     */
    long decodePointer(long raw) {
        long value = raw & ~deltaMask;
        return value == 0 ? 0 : value + valueAdd;
    }

}
