package com.github.unidbg.ios;

import com.github.unidbg.arm.backend.Backend;
import unicorn.UnicornConst;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The dyld shared cache of a device: the libraries of its system, each at its own address and bound to the others already. This
 * reads those of iOS 7 to 18 for arm64, whose pointers are described by slide info of version 1 or 2. Up to iOS 14 it is a single
 * file. Then it has some more next to it, each with its own mappings, and the data of a library is in another one than its code.
 */
final class DyldSharedCache {

    static final String PATH = "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64";
    private static final String MAGIC = "dyld_v1   arm64";

    static final class Mapping {
        final long address;
        final long size;
        final int prot;
        private final int maxProt;
        private final int flags;
        final File file;
        private final ByteBuffer content; // of the file
        final int offset;
        /** Null when it has no pointers, or such that are as they are used. */
        private final SlideInfo slideInfo;

        /**
         * @param position of its dyld_cache_mapping_info
         * @param flags    DYLD_CACHE_MAPPING_*
         */
        private Mapping(File file, ByteBuffer content, int position, int flags, SlideInfo slideInfo) {
            this.file = file;
            this.content = content;
            this.address = content.getLong(position);
            this.size = content.getLong(position + 8);
            this.offset = Math.toIntExact(content.getLong(position + 16));
            this.maxProt = content.getInt(position + 24);
            this.prot = content.getInt(position + 28);
            this.flags = flags;
            this.slideInfo = slideInfo;
        }

        boolean contains(long address) {
            return address >= this.address && address < this.address + size;
        }

        /**
         * @return whether dyld lets nobody write there, but for the time that it needs to itself
         */
        boolean isConstantData() {
            return (flags & (CONST_DATA | CONST_TPRO_DATA)) == CONST_DATA;
        }

        private ByteBuffer getBuffer(long address) {
            ByteBuffer buffer = content.duplicate().order(ByteOrder.LITTLE_ENDIAN);
            buffer.position((int) (offset + address - this.address));
            return buffer;
        }
    }

    private final File file;
    private final ByteBuffer buffer;
    /** In the order of their addresses, the first one with the header. */
    final List<Mapping> mappings = new ArrayList<>();
    private final Map<String, SharedCacheImage> images = new LinkedHashMap<>();

    DyldSharedCache(File file) throws IOException {
        this.file = file;
        buffer = map(file);
        String magic = readString(buffer, 0);
        if (!MAGIC.equals(magic)) {
            throw new UnsupportedOperationException("The dyld shared cache " + file + " is of another kind: " + magic);
        }
        addMappings(file, buffer);
        boolean split = getHeaderSize(buffer) > IMAGES_OFFSET; // since iOS 15
        if (split) {
            int others = buffer.getInt(SUB_CACHE_ARRAY_OFFSET), count = buffer.getInt(SUB_CACHE_ARRAY_OFFSET + 4);
            boolean named = hasObjcOptimizations(); // since iOS 16 such an entry also has how the name goes on
            for (int i = 0; i < count; i++) {
                File other = new File(file.getPath() + (named ? readString(buffer, others + i * 56 + 24) : "." + (i + 1)));
                addMappings(other, map(other));
            }
        }
        int offsets = split ? IMAGES_OFFSET : 0x18;
        int imagesOffset = buffer.getInt(offsets), imagesCount = buffer.getInt(offsets + 4);
        for (int i = 0; i < imagesCount; i++) {
            int image = imagesOffset + i * 32;
            long address = buffer.getLong(image);
            int pathOffset = buffer.getInt(image + 24);
            String path = readString(buffer, pathOffset);
            images.put(path, new SharedCacheImage(this, path, mappings.get(0).address + pathOffset, address));
        }
    }

    private static final int SUB_CACHE_ARRAY_OFFSET = 0x188;
    private static final int IMAGES_OFFSET = 0x1c0;
    private static final int OBJC_OPTS_OFFSET = 0x1d0;

    /**
     * @return whether it has them itself, as since iOS 16. Before they are in libobjc
     */
    boolean hasObjcOptimizations() {
        return getHeaderSize(buffer) > OBJC_OPTS_OFFSET;
    }

    /**
     * @return the address of ObjCOptimizationHeader
     */
    long getObjcOptimizations() {
        return mappings.get(0).address + buffer.getLong(OBJC_OPTS_OFFSET);
    }

    private static ByteBuffer map(File file) throws IOException {
        return map(file, 0, Math.min(file.length(), Integer.MAX_VALUE)); // what is behind that are symbols
    }

    private static ByteBuffer map(File file, long offset, long size) throws IOException {
        try (FileChannel channel = FileChannel.open(file.toPath())) {
            return channel.map(FileChannel.MapMode.READ_ONLY, offset, size).order(ByteOrder.LITTLE_ENDIAN);
        }
    }

    /**
     * The mappings follow the header, which has got more with the time.
     */
    private static int getHeaderSize(ByteBuffer buffer) {
        return buffer.getInt(0x10);
    }

    private void addMappings(File file, ByteBuffer buffer) {
        int headerSize = getHeaderSize(buffer), count = buffer.getInt(0x14);
        for (int i = 0; i < count; i++) {
            int flags = headerSize > MAPPING_WITH_SLIDE_OFFSET ? (int) buffer.getLong(buffer.getInt(MAPPING_WITH_SLIDE_OFFSET) + i * 56 + 40) : 0;
            mappings.add(new Mapping(file, buffer, headerSize + i * 32, flags, readSlideInfo(buffer, headerSize, i)));
        }
    }

    private static final int CONST_DATA = 1 << 2; // DYLD_CACHE_MAPPING_*
    private static final int CONST_TPRO_DATA = 1 << 6;

    private static SlideInfo readSlideInfo(ByteBuffer buffer, int headerSize, int mapping) {
        long offset;
        if (headerSize > MAPPING_WITH_SLIDE_OFFSET) { // since iOS 14 every mapping can have one
            offset = buffer.getLong(buffer.getInt(MAPPING_WITH_SLIDE_OFFSET) + mapping * 56 + 24);
        } else {
            offset = mapping == 1 ? buffer.getLong(0x38) : 0;
        }
        if (offset == 0) {
            return null;
        }
        int version = buffer.getInt(Math.toIntExact(offset));
        switch (version) {
            case 1: // up to iOS 9 it only tells where the pointers are, which are as they are used
                return null;
            case 2:
                return new SlideInfo(buffer, (int) offset);
            default:
                throw new UnsupportedOperationException("slide info of version " + version);
        }
    }

    private static final int MAPPING_WITH_SLIDE_OFFSET = 0x138;

    static String readString(ByteBuffer buffer, int offset) {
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
     * The images have only the symbols that they export. The other ones are at the end of the file up to iOS 14.
     *
     * @return the addresses of the functions and the data that the image does not export
     */
    Map<String, Long> getLocalSymbols(SharedCacheImage image) throws IOException {
        ByteBuffer info = map(file, buffer.getLong(0x48), buffer.getLong(0x50)); // dyld_cache_local_symbols_info
        int symbols = info.getInt(0), strings = info.getInt(8), entries = info.getInt(16);
        int imageOffset = getBuffer(image.address).position();
        for (int entry = entries; entry < entries + info.getInt(20) * 12; entry += 12) {
            if (info.getInt(entry) == imageOffset) {
                Map<String, Long> addresses = new HashMap<>();
                int first = symbols + info.getInt(entry + 4) * NLIST_SIZE;
                for (int symbol = first; symbol < first + info.getInt(entry + 8) * NLIST_SIZE; symbol += NLIST_SIZE) {
                    addresses.put(readString(info, strings + info.getInt(symbol)), info.getLong(symbol + 8));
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
     * @return whether nobody can write there
     */
    boolean isImmutable(long begin, long end) {
        return mappings.stream().anyMatch(mapping -> (mapping.maxProt & UnicornConst.UC_PROT_WRITE) == 0 && mapping.contains(begin) && end <= mapping.address + mapping.size);
    }

    /**
     * @return the file with this address, from there on: where a load command tells of an offset, it is one in the file that has
     * the segment
     */
    ByteBuffer getBuffer(long address) {
        return findMapping(address).getBuffer(address);
    }

    String readString(long address) {
        ByteBuffer buffer = getBuffer(address);
        return readString(buffer, buffer.position());
    }

    /**
     * @return the version of iOS that it is of, as Mach-O files have it
     */
    int getSystemVersion() {
        return buffer.getInt(0x16c);
    }

    /**
     * @return whether a thread-local variable has numbers of 32 bits behind its thunk, as since iOS 18: a key, its offset, and where
     * the content is that they all begin with
     */
    boolean hasShortThreadLocals() {
        return (buffer.getInt(0xdc) & 1 << 12) != 0;
    }

    private Mapping findMapping(long address) {
        return mappings.stream().filter(mapping -> mapping.contains(address)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("0x" + Long.toHexString(address) + " is not in the dyld shared cache"));
    }

    /**
     * Has the pointers of the mappings, which have to be mapped to their files already, as they are used. The pages that have some no
     * longer are those of the file then, and take memory.
     */
    void decodePointers(Backend backend) {
        for (Mapping mapping : mappings) {
            if (mapping.slideInfo == null) {
                continue;
            }
            int pageSize = mapping.slideInfo.getPageSize();
            long end;
            for (long offset = 0; offset < mapping.size; offset = end) {
                end = offset + pageSize;
                if (!mapping.slideInfo.hasPointers(offset)) {
                    continue;
                }
                while (end < mapping.size && end - offset < MAX_DECODED && mapping.slideInfo.hasPointers(end)) {
                    end += pageSize;
                }
                byte[] content = new byte[(int) (end - offset)];
                mapping.getBuffer(mapping.address + offset).get(content);
                mapping.slideInfo.decodePointers(ByteBuffer.wrap(content).order(ByteOrder.LITTLE_ENDIAN), offset);
                backend.mem_write(mapping.address + offset, content);
            }
        }
    }

    private static final int MAX_DECODED = 1 << 24; // at once

    /**
     * @param address where the file has it
     * @param raw     a pointer as the file has it
     */
    long decodePointer(long address, long raw) {
        Mapping mapping = findMapping(address);
        return mapping.slideInfo == null ? raw : mapping.slideInfo.decodePointer(raw);
    }

    /**
     * How the pointers of a mapping are packed since iOS 10, with which the kernel finds them. The cache is always where it was made
     * for, so there is no slide to add.
     */
    private static final class SlideInfo {

        private static final int DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE = 0x4000;
        private static final int DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA = 0x8000;

        private final ByteBuffer buffer;
        private final int offset; // of dyld_cache_slide_info2
        private final long deltaMask, valueAdd;

        SlideInfo(ByteBuffer buffer, int offset) {
            this.buffer = buffer;
            this.offset = offset;
            this.deltaMask = buffer.getLong(offset + 24);
            this.valueAdd = buffer.getLong(offset + 32);
        }

        int getPageSize() {
            return buffer.getInt(offset + 4);
        }

        /**
         * @return where the first pointer of the page is
         */
        private int getPageStart(long offset) {
            return buffer.getShort(this.offset + buffer.getInt(this.offset + 8) + (int) (offset / getPageSize()) * 2) & 0xffff;
        }

        /**
         * @param offset of the page in the mapping
         */
        boolean hasPointers(long offset) {
            return getPageStart(offset) != DYLD_CACHE_SLIDE_PAGE_ATTR_NO_REBASE;
        }

        /**
         * The pointers of a page are a chain: some bits of each have the distance to the next one, in words of four bytes.
         *
         * @param data   whole pages that have pointers
         * @param offset of them in the mapping
         */
        void decodePointers(ByteBuffer data, long offset) {
            int pageSize = getPageSize();
            int deltaShift = Long.numberOfTrailingZeros(deltaMask) - 2;
            for (int page = 0; page < data.capacity(); page += pageSize) {
                int start = getPageStart(offset + page);
                if ((start & DYLD_CACHE_SLIDE_PAGE_ATTR_EXTRA) != 0) {
                    throw new UnsupportedOperationException("the page at offset 0x" + Long.toHexString(offset + page) + " has more than one chain: 0x" + Integer.toHexString(start));
                }
                int position = page + start * 4;
                long delta;
                do {
                    long raw = data.getLong(position);
                    delta = (raw & deltaMask) >>> deltaShift;
                    data.putLong(position, decodePointer(raw));
                    position += (int) delta;
                } while (delta != 0);
            }
        }

        long decodePointer(long raw) {
            long value = raw & ~deltaMask;
            return value == 0 ? 0 : value + valueAdd;
        }
    }

}
