package com.github.unidbg.ios;

import com.github.unidbg.Utils;
import com.github.unidbg.arm.backend.FileChanges;
import unicorn.UnicornConst;

import java.io.File;
import java.io.FileNotFoundException;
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
import java.util.NavigableMap;
import java.util.TreeMap;

/**
 * The dyld shared cache of a device: the libraries of its system, each at its own address and bound to the others already. This
 * reads those of iOS 7 to 27 for arm64, and those of arm64e, which a device from the A12 on has for all programs. Up to iOS 14 it
 * is a single file. Then it has some more next to it, each with its own mappings, and the data of a library is in another one than
 * its code.
 */
final class DyldSharedCache {

    private static final String PATH = "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_";
    private static final String[] ARCHITECTURES = {"arm64", "arm64e"};

    /**
     * @param firmware a directory with the files of a system
     */
    static DyldSharedCache find(File firmware) throws IOException {
        if (HostSystem.ROOT.equals(firmware)) {
            return new DyldSharedCache(new File(HostSystem.SHARED_CACHE), HostSystem.SHARED_CACHE);
        }
        for (String architecture : ARCHITECTURES) {
            String path = PATH + architecture;
            File file = new File(firmware, path);
            if (file.exists()) {
                return new DyldSharedCache(file, path);
            }
        }
        throw new FileNotFoundException(PATH + String.join(" or ", ARCHITECTURES) + " in " + firmware);
    }

    /**
     * The memory of a mapping has its pointers as they are used, and those to the function variants.
     */
    static final class Mapping implements FileChanges {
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
        private final NavigableMap<Long, Long> variants = new TreeMap<>(); // by the offsets of the pointers to them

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

        /**
         * @return whether a thread can only write there while it calls a function by _dyld_call_with_writable_tpro_memory
         */
        boolean isProtectedData() {
            return (flags & CONST_TPRO_DATA) != 0;
        }

        @Override
        public boolean isChanged(long offset) {
            if (!variants.subMap(offset, offset + PAGE_SIZE).isEmpty()) {
                return true;
            }
            for (long page = offset; slideInfo != null && page < offset + PAGE_SIZE; page += slideInfo.pageSize) {
                if (slideInfo.hasPointers(page)) {
                    return true;
                }
            }
            return false;
        }

        @Override
        public void apply(long offset, ByteBuffer content) {
            for (int page = 0; slideInfo != null && page < content.capacity(); page += slideInfo.pageSize) {
                if (slideInfo.hasPointers(offset + page)) {
                    slideInfo.decodePointers(content, page, offset + page);
                }
            }
            variants.subMap(offset, offset + content.capacity()).forEach((pointer, function) -> content.putLong((int) (pointer - offset), function));
        }

        private ByteBuffer getBuffer(long address) {
            ByteBuffer buffer = content.duplicate().order(ByteOrder.LITTLE_ENDIAN);
            buffer.position((int) (offset + address - this.address));
            return buffer;
        }
    }

    private final File file;
    /** On the device. */
    final String path;
    private final ByteBuffer buffer;
    /** In the order of their addresses, the first one with the header. */
    final List<Mapping> mappings = new ArrayList<>();
    private final Map<String, SharedCacheImage> images = new LinkedHashMap<>();

    private DyldSharedCache(File file, String path) throws IOException {
        this.file = file;
        this.path = path;
        buffer = map(file);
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
            int entry = imagesOffset + i * 32;
            long address = buffer.getLong(entry);
            int pathOffset = buffer.getInt(entry + 24);
            String image = readString(buffer, pathOffset);
            images.put(image, new SharedCacheImage(this, image, mappings.get(0).address + pathOffset, address));
        }
        readFunctionVariants();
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

    private static final int SEND_LIBRARIES_OFFSET = 0x80;

    /**
     * Since iOS 27 the cache has a copy of objc_msgSend for each part of it.
     *
     * @return where the offsets of the libraries with them are, and how many
     */
    long[] getMessageSendLibraries() {
        long base = mappings.get(0).address;
        ByteBuffer list = getBuffer(base + getBuffer(getObjcOptimizations() + SEND_LIBRARIES_OFFSET).getLong());
        long count = list.getLong();
        return new long[]{base + list.getLong(), count};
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
        return SlideInfo.read(buffer, Math.toIntExact(offset));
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
        SharedCacheImage image = images.get(path);
        return image == null && getHeaderSize(buffer) > PATHS_OFFSET ? findImage(path) : image;
    }

    private static final int PATHS_OFFSET = 0x108;

    /**
     * Goes through a trie that also has the other paths of a library: those with a symbolic link, for which there is no file on the
     * device either.
     */
    private SharedCacheImage findImage(String path) {
        ByteBuffer nodes = getBuffer(buffer.getLong(PATHS_OFFSET)).slice();
        int matched = 0;
        while (true) {
            int terminalSize = Utils.readULEB128(nodes).intValue();
            if (matched == path.length()) {
                return terminalSize == 0 ? null : new ArrayList<>(images.values()).get(Utils.readULEB128(nodes).intValue());
            }
            nodes.position(nodes.position() + terminalSize);
            int children = nodes.get() & 0xff, length = -1;
            for (int i = 0; i < children && length == -1; i++) {
                String edge = readString(nodes, nodes.position());
                nodes.position(nodes.position() + edge.length() + 1);
                int child = Utils.readULEB128(nodes).intValue();
                if (path.startsWith(edge, matched)) {
                    length = edge.length();
                    nodes.position(child);
                }
            }
            if (length == -1) {
                return null;
            }
            matched += length;
        }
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

    boolean isOutside(long address) {
        return mappings.stream().noneMatch(mapping -> mapping.contains(address));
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
     * Since iOS 26 a function can have implementations for some processes only. The pointers to such a one are null in the file, and
     * dyld sets them at the start of a process. Here they get the default one, which comes last: the others are for a process that is
     * translated or not to read behind the end of what it copies, and for one with a feature that dyld does not name.
     */
    private void readFunctionVariants() {
        long address = getHeaderSize(buffer) > FUNCTION_VARIANTS_OFFSET ? buffer.getLong(FUNCTION_VARIANTS_OFFSET) : 0;
        if (address == 0) {
            return;
        }
        ByteBuffer info = getBuffer(address); // struct dyld_cache_function_variant_info
        int version = info.getInt();
        if (version != 1) {
            throw new UnsupportedOperationException("function variants of version " + version);
        }
        int count = info.getInt();
        for (int i = 0; i < count; i++) {
            long pointer = info.getLong(), tables = info.getLong(), image = info.getLong();
            int table = info.getInt() & 0xfff;
            info.getInt(); // the number of the image and the size of its tables
            Mapping mapping = findMapping(pointer);
            mapping.variants.put(pointer - mapping.address, image + getDefaultVariant(getBuffer(tables), table));
        }
    }

    private static final int FUNCTION_VARIANTS_OFFSET = 0x208;
    private static final int VARIANTS_PER_PROCESS = 1;

    /**
     * @param tables of an image: their count, where each of them is, and then the tables with their kind, the count of the entries, and
     *               the offset of an implementation in the image with four conditions for each
     */
    private static int getDefaultVariant(ByteBuffer tables, int index) {
        ByteBuffer table = tables.slice().order(ByteOrder.LITTLE_ENDIAN);
        table.position(table.getInt(4 + index * 4));
        int kind = table.getInt(), count = table.getInt();
        long last = table.getLong(table.position() + (count - 1) * 8);
        if (kind != VARIANTS_PER_PROCESS || (int) last < 0 || last >>> 32 != 0) {
            throw new UnsupportedOperationException("function variants of kind " + kind + ", the last of " + count + " is 0x" + Long.toHexString(last));
        }
        return (int) last;
    }

    /**
     * @param address where the file has it
     * @param raw     a pointer as the file has it. The null pointers are not packed
     */
    long decodePointer(long address, long raw) {
        Mapping mapping = findMapping(address);
        return raw == 0 || mapping.slideInfo == null ? raw : mapping.slideInfo.decodePointer(raw);
    }

}
