package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.pointer.UnidbgPointer;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;

/**
 * What the dyld shared cache has prepared for the Objective-C runtime, which asks dyld for it since iOS 15: tables of the selectors,
 * the classes and the protocols of all its libraries. The names are found with perfect hashes, as common/OptimizerObjC.h of dyld-955
 * tells. Only the place of the tables is another one since iOS 16.
 */
final class ObjcOptimizations {

    private final Emulator<?> emulator;
    private final DyldSharedCache cache;
    /** The addresses of the tables. */
    private final long selectors, classes, protocols;
    /** Those of objc_headeropt_ro_t and objc_headeropt_rw_t. */
    final long images, imageStates;
    /** What the names in the lists of methods are offsets from. */
    final long selectorBase;

    private ObjcOptimizations(Emulator<?> emulator, DyldSharedCache cache, long selectors, long classes, long protocols, long images, long imageStates, long selectorBase) {
        this.emulator = emulator;
        this.cache = cache;
        this.selectors = selectors;
        this.classes = classes;
        this.protocols = protocols;
        this.images = images;
        this.imageStates = imageStates;
        this.selectorBase = selectorBase;
    }

    /**
     * @param address of objc_opt_t, from which on its offsets count
     */
    static ObjcOptimizations ofLibrary(Emulator<?> emulator, DyldSharedCache cache, long address) {
        return new ObjcOptimizations(emulator, cache, readTable(cache, address, 8), readTable(cache, address, 32), readTable(cache, address, 36),
                readTable(cache, address, 12), readTable(cache, address, 24), address + cache.getBuffer(address + 40).getLong());
    }

    private static long readTable(DyldSharedCache cache, long address, int offset) {
        return address + cache.getBuffer(address + offset).getInt();
    }

    static ObjcOptimizations ofCache(Emulator<?> emulator, DyldSharedCache cache) {
        ByteBuffer header = cache.getBuffer(cache.getObjcOptimizations());
        header.position(header.position() + 8); // behind the version and the flags
        long base = cache.mappings.get(0).address, images = base + header.getLong(), imageStates = base + header.getLong(), selectors = base + header.getLong();
        return new ObjcOptimizations(emulator, cache, selectors, base + header.getLong(), base + header.getLong(), images, imageStates, base + header.getLong());
    }

    /**
     * @return the selector that the libraries of the cache use, or 0 when they have none with the name
     */
    long findSelector(String name) {
        Table table = new Table(selectors);
        int index = table.find(name);
        return index == -1 ? 0 : table.getName(index);
    }

    List<Long> findClasses(String name) {
        return findObjects(classes, name);
    }

    List<Long> findProtocols(String name) {
        return findObjects(protocols, name);
    }

    int getClassCount() {
        Table table = new Table(classes);
        return table.occupied + table.getInt(table.objects + table.capacity * 8);
    }

    /**
     * @return those with the name in the libraries that are loaded
     */
    private List<Long> findObjects(long address, String name) {
        Table table = new Table(address);
        int index = table.find(name);
        if (index == -1) {
            return Collections.emptyList();
        }
        long object = table.getLong(table.objects + index * 8);
        int first = table.objects + index * 8, count = 1;
        if ((object & 1) != 0) { // several libraries have one
            first = table.objects + table.capacity * 8 + 4 + (int) (object >>> 1) * 8; // the number of all of them is in front of the first
            count = (int) (object >>> 48);
        }
        List<Long> objects = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            long candidate = table.getLong(first + i * 8); // isDuplicate 1, objectCacheOffset 47, dylibObjCIndex 16
            if (isLoaded((int) (candidate >>> 48))) {
                objects.add(cache.mappings.get(0).address + (candidate << 16 >>> 17));
            }
        }
        return objects;
    }

    /**
     * @param library its index in objc_headeropt_rw_t, where the runtime marks what is loaded
     */
    boolean isLoaded(int library) {
        UnidbgPointer headers = Objects.requireNonNull(UnidbgPointer.pointer(emulator, imageStates));
        return (headers.getLong(8 + (long) library * headers.getInt(4)) & 1) != 0;
    }

    /**
     * One of the precomputed hash tables.
     */
    private final class Table {
        private static final int SCRAMBLE = 32, TAB = SCRAMBLE + 256 * 4;

        private final long address;
        private final ByteBuffer buffer;
        private final int begin;
        private final int capacity, occupied, mask;
        private final int checkBytes, names, objects; // the last ones are only in the tables of classes and protocols

        private Table(long address) {
            this.address = address;
            this.buffer = cache.getBuffer(address);
            this.begin = buffer.position();
            this.capacity = getInt(4);
            this.occupied = getInt(8);
            this.mask = getInt(16);
            this.checkBytes = TAB + mask + 1;
            this.names = checkBytes + capacity;
            this.objects = names + capacity * 4;
        }

        private int getInt(int offset) {
            return buffer.getInt(begin + offset);
        }

        private long getLong(int offset) {
            return buffer.getLong(begin + offset);
        }

        private long getName(int index) {
            return address + getInt(names + index * 4);
        }

        /**
         * @return -1 when the name is not in the table
         */
        private int find(String name) {
            byte[] key = name.getBytes(StandardCharsets.UTF_8);
            long hash = hash(key, getLong(24));
            int index = (int) (hash >>> getInt(12)) ^ getInt(SCRAMBLE + (buffer.get(begin + TAB + ((int) hash & mask)) & 0xff) * 4);
            int first = key.length == 0 ? 0 : key[0];
            byte check = (byte) ((first & 7) << 5 | key.length & 0x1f);
            if (buffer.get(begin + checkBytes + index) != check || getInt(names + index * 4) == 0) {
                return -1;
            }
            return name.equals(cache.readString(getName(index))) ? index : -1;
        }
    }

    /**
     * The function lookup8 of Bob Jenkins: the key is taken in 24 bytes at a time.
     */
    private static long hash(byte[] key, long level) {
        long a = level, b = level, c = 0x9e3779b97f4a7c13L;
        boolean last = false;
        for (int offset = 0; !last; offset += 24) {
            last = key.length - offset < 24;
            a += read(key, offset);
            b += read(key, offset + 8);
            c += last ? key.length + (read(key, offset + 16) << 8) : read(key, offset + 16);
            a -= b; a -= c; a ^= c >>> 43;
            b -= c; b -= a; b ^= a << 9;
            c -= a; c -= b; c ^= b >>> 8;
            a -= b; a -= c; a ^= c >>> 38;
            b -= c; b -= a; b ^= a << 23;
            c -= a; c -= b; c ^= b >>> 5;
            a -= b; a -= c; a ^= c >>> 35;
            b -= c; b -= a; b ^= a << 49;
            c -= a; c -= b; c ^= b >>> 11;
            a -= b; a -= c; a ^= c >>> 12;
            b -= c; b -= a; b ^= a << 18;
            c -= a; c -= b; c ^= b >>> 22;
        }
        return c;
    }

    /**
     * @return eight bytes, with zeros in place of those behind the end
     */
    private static long read(byte[] key, int offset) {
        long value = 0;
        for (int i = 0; i < 8 && offset + i < key.length; i++) {
            value |= (key[offset + i] & 0xffL) << i * 8;
        }
        return value;
    }

}
