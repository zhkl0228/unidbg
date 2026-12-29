package com.github.unidbg.arm.backend;

import unicorn.UnicornConst;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.NavigableMap;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.LongUnaryOperator;

/**
 * The pages of the guest of a hardware backend, by its stage 1 translation tables, for a TCR_EL1 with a 4 KB granule and a
 * T0SZ of 28: a level 1 table of the 36-bit addresses, and under it a level 2 table for each 1 GB and a level 3 table for
 * each 2 MB where a page is mapped. A page is Normal memory of attribute 0 of MAIR_EL1, with the permissions its mapping
 * gives EL0. An access to a page nothing maps, or that its permissions do not allow, is an abort the guest's EL1 takes with
 * the address in FAR_EL1, whatever the instruction.
 * <p>
 * A page maps to itself, but for memory that the host has already, which may be shared with other pages, or lie in the
 * pages of the host otherwise than the guest has it: that is at the physical addresses from {@link #ALIASES} on. So is the
 * memory of the pages that have these addresses in the guest, such as those the kernel of iOS gives a process.
 * <p>
 * The host gives the guest its memory in pages of its own, which may be larger: the 16 KB ones of an Apple Silicon Mac, or
 * up to 64 KB with Linux. One is there as long as a page of mem_map is on it, whatever the permissions, which the tables
 * alone tell: pages of 4 KB with different permissions, or with none mapped between them, share it.
 * <p>
 * An executable page that code run by steps is on is closed while the code does not run by steps: EL0 takes an
 * instruction abort fetching from it, which opens it, see {@link #setClosing(long[])}.
 * <p>
 * The TLB never holds an entry that faults: only unmapping a page, changing its permissions, or opening or closing it
 * leaves it a stale one, which the guest then invalidates before it runs again.
 */
public class Stage1PageTables {

    /**
     * The memory the host gives the guest, by pages of the host, and how the guest learns of a stale TLB.
     */
    public interface HostMemory {
        /**
         * Gives the guest size bytes at address.
         *
         * @param hostAddress where the host has them already, or 0 for new memory, all zero
         */
        void map(long address, long size, long hostAddress);
        /**
         * Gives the guest size bytes at address, whose content the host adds when somebody first uses it.
         */
        default void mapLate(long address, long size) {
            throw new UnsupportedOperationException();
        }
        void unmap(long address, long size);
        /**
         * Tells that pages of the guest map to the physical addresses from this one on, or to themselves again.
         */
        void setPhysicalAddress(long address, long size, long physicalAddress);
        /**
         * Writes to memory that {@link #map(long, long, long)} gave, in one page of the host, whether a page of mem_map is
         * there or not.
         */
        void write(long address, byte[] bytes);
        void invalidateTlb();
    }

    public static final int GRANULE = 0x1000;
    private static final int ENTRIES = GRANULE / 8;
    private static final long ADDRESS_SPACE = 1L << 36;
    /**
     * Where the addresses end that pages can map to themselves at.
     */
    public static final long ALIASES = ADDRESS_SPACE - (4L << 30);
    private static final long CHUNK = 0x100000; // the memory of the tables grows 1 MB at a time

    private static final long VALID = 0b11; // a table at levels 1 and 2, a page at level 3
    private static final long NORMAL = 1L << 10 | 3L << 8; // AF, inner shareable, attribute 0 of MAIR_EL1
    private static final long AP_EL0_READ_WRITE = 1L << 6;
    private static final long AP_EL0_READ = 3L << 6;
    private static final long AP_EL1_READ = 2L << 6;
    private static final long PXN = 1L << 53;
    private static final long UXN = 1L << 54;
    private static final long EL0_MAPPING = 1L << 55; // a bit for software, which walks ignore: a page of mem_map
    private static final long CLOSED = 1L << 56; // a bit for software: an executable page of mem_map, closed
    private static final long ALIASED = 1L << 57; // a bit for software: a page that maps to one from ALIASES on
    private static final long PHYSICAL_ADDRESS = ADDRESS_SPACE - GRANULE;

    private static class Table {
        final long address;
        final long[] entries = new long[ENTRIES];
        boolean dirty = true;
        Table(long address) {
            this.address = address;
        }
    }

    /**
     * Memory at the physical addresses from ALIASES on.
     */
    private static class Alias {
        final long size;
        long mapped; // how much of it pages of the guest map to
        Alias(long size, long mapped) {
            this.size = size;
            this.mapped = mapped;
        }
    }

    private final HostMemory memory;
    private final int hostPageSize;
    private final Table level1;
    private final Map<Long, Table> level2 = new HashMap<>(); // by the address >> 30
    private final Map<Long, Table> level3 = new HashMap<>(); // by the address >> 21
    private final List<Table> tables = new ArrayList<>();
    private final NavigableMap<Long, Alias> aliases = new TreeMap<>(); // by where they begin
    private long next;
    private long end;
    private boolean tlbStale;
    /**
     * The code run by steps, [begin, end] pairs with the end inclusive, as unicorn has them.
     */
    private long[] closing = new long[0];
    /**
     * The pages of that code opened since they last closed.
     */
    private final Set<Long> opened = new HashSet<>();

    /**
     * @param hostPageSize the size of the host's pages
     * @param address      the level 1 table, which TTBR0_EL1 holds, with the memory of the others after it
     */
    public Stage1PageTables(HostMemory memory, int hostPageSize, long address) {
        this.memory = memory;
        this.hostPageSize = hostPageSize;
        this.next = address;
        this.end = address;
        this.level1 = allocate();
        flush();
    }

    private Table allocate() {
        if (next == end) {
            memory.map(end, CHUNK, 0);
            end += CHUNK;
        }
        Table table = new Table(next);
        next += GRANULE;
        tables.add(table);
        return table;
    }

    /**
     * The level 3 table of the address, allocated with its level 2 table when there is none yet. Finding one without
     * allocating it takes {@code level3.get(address >>> 21)}: the map holds the tables of every level 2 table.
     */
    private Table level3(long address) {
        Table table2 = level2.get(address >>> 30);
        if (table2 == null) {
            table2 = allocate();
            level2.put(address >>> 30, table2);
            level1.entries[(int) (address >>> 30)] = table2.address | VALID;
            level1.dirty = true;
        }
        Table table3 = level3.get(address >>> 21);
        if (table3 == null) {
            table3 = allocate();
            level3.put(address >>> 21, table3);
            table2.entries[(int) (address >>> 21) & (ENTRIES - 1)] = table3.address | VALID;
            table2.dirty = true;
        }
        return table3;
    }

    private static void checkRange(long address, long size) {
        if ((address & (GRANULE - 1)) != 0 || (size & (GRANULE - 1)) != 0 || size <= 0 || address < 0 || address + size > ADDRESS_SPACE) {
            throw new BackendException("Not pages of the 36-bit addresses: address=0x" + Long.toHexString(address) + ", size=0x" + Long.toHexString(size));
        }
    }

    /**
     * The entry of a page EL0 reaches with perms: Linux's for arm64, which has no page EL0 may write but not read, makes
     * one of PROT_WRITE alone readable too.
     */
    private static long el0Page(long physicalAddress, int perms) {
        long entry = physicalAddress | NORMAL | PXN | EL0_MAPPING | VALID;
        if ((perms & UnicornConst.UC_PROT_WRITE) != 0) {
            entry |= AP_EL0_READ_WRITE;
        } else if ((perms & UnicornConst.UC_PROT_READ) != 0) {
            entry |= AP_EL0_READ;
        }
        if ((perms & UnicornConst.UC_PROT_EXEC) == 0) {
            entry |= UXN;
        }
        return entry;
    }

    /**
     * Maps pages of mem_map, all zero.
     */
    public void map(long address, long size, int perms) {
        checkNotMapped(address, size);
        if (address + size > ALIASES) {
            mapAliased(address, size, perms, 0);
            return;
        }
        long[] hostPages = freeHostPages(address, size);
        if (hostPages[0] < hostPages[1]) {
            memory.map(hostPages[0], hostPages[1] - hostPages[0], 0);
        }
        mapPages(address, size, page -> closed(page, el0Page(page, perms)));
    }

    /**
     * Maps pages of mem_map, whose content the host adds when somebody first uses them.
     *
     * @return where the pages of the host begin and end that this is so for. The others hold pages beside these too, and are there
     */
    public long[] mapLate(long address, long size, int perms) {
        checkNotMapped(address, size);
        if (address + size > ALIASES) {
            throw new BackendException("No physical memory at these addresses: address=0x" + Long.toHexString(address) + ", size=0x" + Long.toHexString(size));
        }
        long[] hostPages = freeHostPages(address, size);
        if (hostPages[0] < hostPages[1]) {
            memory.mapLate(hostPages[0], hostPages[1] - hostPages[0]);
        }
        mapPages(address, size, page -> closed(page, el0Page(page, perms)));
        return hostPages;
    }

    /**
     * Maps pages of mem_map to memory that the host has.
     *
     * @param shared whether somebody else has the memory too: then it is not cleared when the pages are unmapped, and the
     *               pages beside them do not get what is left of the host's pages
     */
    public void map(long address, long size, int perms, long hostAddress, boolean shared) {
        checkNotMapped(address, size);
        if ((hostAddress & (GRANULE - 1)) != 0) {
            throw new BackendException("Not pages in the memory of the host: address=0x" + Long.toHexString(address) + ", hostAddress=0x" + Long.toHexString(hostAddress));
        }
        if (shared || ((address | size | hostAddress) & (hostPageSize - 1)) != 0 || address + size > ALIASES) {
            mapAliased(address, size, perms, hostAddress);
        } else {
            memory.map(address, size, hostAddress);
            mapPages(address, size, page -> closed(page, el0Page(page, perms)));
        }
    }

    /**
     * @param hostAddress 0 for new memory
     */
    private void mapAliased(long address, long size, int perms, long hostAddress) {
        long physicalAddress = mapAlias(size, hostAddress);
        memory.setPhysicalAddress(address, size, physicalAddress);
        mapPages(address, size, page -> closed(page, el0Page(page - address + physicalAddress, perms) | ALIASED));
    }

    /**
     * Gives the guest the pages of the host that the memory is on, at the first physical addresses that are free.
     *
     * @return the physical address of the memory
     */
    private long mapAlias(long size, long hostAddress) {
        long hostBegin = hostAddress & -hostPageSize;
        long hostSize = ((hostAddress + size + hostPageSize - 1) & -hostPageSize) - hostBegin;
        long begin = ALIASES;
        for (Map.Entry<Long, Alias> alias : aliases.entrySet()) {
            if (alias.getKey() - begin >= hostSize) {
                break;
            }
            begin = alias.getKey() + alias.getValue().size;
        }
        if (begin + hostSize > ADDRESS_SPACE) {
            throw new BackendException("No physical addresses left for memory of the host: size=0x" + Long.toHexString(size));
        }
        memory.map(begin, hostSize, hostBegin);
        aliases.put(begin, new Alias(hostSize, size));
        return begin + hostAddress - hostBegin;
    }

    /**
     * Takes the pages of the host back that no page of the guest maps to any longer.
     *
     * @param end may be that of another alias than the beginning is in
     */
    private void unmapAliases(long begin, long end) {
        for (long address = begin; address < end; ) {
            Map.Entry<Long, Alias> entry = aliases.floorEntry(address);
            Alias alias = entry.getValue();
            long partEnd = Math.min(end, entry.getKey() + alias.size);
            alias.mapped -= partEnd - address;
            if (alias.mapped == 0) {
                aliases.remove(entry.getKey());
                memory.unmap(entry.getKey(), alias.size);
            }
            address = partEnd;
        }
    }

    /**
     * The pages of the host that [address, address + size) is on and no page of mem_map that maps to itself: where they begin
     * and end, the end not above the beginning when there are none. Only the first and the last may hold pages beside the range.
     */
    private long[] freeHostPages(long address, long size) {
        long begin = address & -hostPageSize;
        long end = (address + size + hostPageSize - 1) & -hostPageSize;
        if (holdsPage(begin)) {
            begin += hostPageSize;
        }
        if (begin < end && holdsPage(end - hostPageSize)) {
            end -= hostPageSize;
        }
        return new long[]{begin, end};
    }

    private boolean holdsPage(long hostPage) {
        for (long page = hostPage; page < hostPage + hostPageSize; page += GRANULE) {
            if ((entry(page) & (EL0_MAPPING | ALIASED)) == EL0_MAPPING) {
                return true;
            }
        }
        return false;
    }

    /**
     * The entry of a page as the code run by steps has it: closed when it is an executable page of mem_map that code is
     * on, else as its permissions give it.
     */
    private long closed(long page, long entry) {
        long open = (entry & CLOSED) != 0 ? entry & ~(UXN | CLOSED) : entry;
        if ((open & (EL0_MAPPING | UXN)) != EL0_MAPPING) {
            return open;
        }
        for (int i = 0; i < closing.length; i += 2) {
            if (page <= closing[i + 1] && page + GRANULE > closing[i]) {
                return open | UXN | CLOSED;
            }
        }
        return open;
    }

    /**
     * The code run by steps is now that of ranges, [begin, end] pairs with the end inclusive, as unicorn has them: closes
     * the executable pages of mem_map it is on, the opened ones included, and opens the others.
     */
    public void setClosing(long[] ranges) {
        closing = ranges;
        opened.clear();
        for (Map.Entry<Long, Table> mapped : level3.entrySet()) {
            long base = mapped.getKey() << 21;
            Table table = mapped.getValue();
            for (int i = 0; i < ENTRIES; i++) {
                long entry = table.entries[i];
                long closed = closed(base + (long) i * GRANULE, entry);
                if (closed != entry) {
                    table.entries[i] = closed;
                    table.dirty = true;
                    tlbStale = true;
                }
            }
        }
        flush();
    }

    /**
     * Opens the page of address when it is closed: false when it is not, and the instruction abort there is one of the
     * code's own.
     */
    public boolean open(long address) {
        long page = address & -GRANULE;
        Table table = level3.get(page >>> 21);
        int index = (int) (page >>> 12) & (ENTRIES - 1);
        if (table == null || (table.entries[index] & CLOSED) == 0) {
            return false;
        }
        table.entries[index] &= ~(UXN | CLOSED);
        table.dirty = true;
        opened.add(page);
        tlbStale = true;
        flush();
        return true;
    }

    /**
     * Closes the pages opened since they last closed, which the code run by steps left.
     */
    public void closeOpened() {
        for (long page : opened) {
            Table table = level3.get(page >>> 21);
            int index = (int) (page >>> 12) & (ENTRIES - 1);
            table.entries[index] = closed(page, table.entries[index]);
            table.dirty = true;
        }
        if (!opened.isEmpty()) {
            opened.clear();
            tlbStale = true;
            flush();
        }
    }

    /**
     * Maps pages only EL1 reaches, code or data, in memory the caller has the host give the guest, or in none for a page
     * whose accesses are to leave the guest.
     */
    public void mapEl1(long address, long size, boolean code) {
        checkNotMapped(address, size);
        mapPages(address, size, page -> page | NORMAL | UXN | (code ? AP_EL1_READ : PXN) | VALID);
    }

    private void checkNotMapped(long address, long size) {
        checkRange(address, size);
        for (long page = address; page < address + size; page += GRANULE) {
            if (entry(page) != 0) {
                throw new BackendException("Page mapped already: address=0x" + Long.toHexString(page) + ", entry=0x" + Long.toHexString(entry(page)));
            }
        }
    }

    private void mapPages(long address, long size, LongUnaryOperator entryOf) {
        for (long page = address; page < address + size; page += GRANULE) {
            Table table = level3(page);
            table.entries[(int) (page >>> 12) & (ENTRIES - 1)] = entryOf.applyAsLong(page);
            table.dirty = true;
        }
        flush();
    }

    private void checkMapped(long address, long size) {
        checkRange(address, size);
        for (long page = address; page < address + size; page += GRANULE) {
            if (!isMapped(page)) {
                throw new BackendException("Page not mapped: address=0x" + Long.toHexString(page));
            }
        }
    }

    public void unmap(long address, long size) {
        checkMapped(address, size);
        for (long begin = address; begin < address + size; ) {
            long aliased = entry(begin) & ALIASED, physicalAddress = entry(begin) & PHYSICAL_ADDRESS;
            long end = begin + GRANULE;
            while (end < address + size && (entry(end) & (ALIASED | PHYSICAL_ADDRESS)) == (aliased | (physicalAddress + end - begin))) {
                end += GRANULE;
            }
            clearEntries(begin, end - begin);
            if (aliased == 0) {
                unmapHostPages(begin, end - begin);
            } else {
                memory.setPhysicalAddress(begin, end - begin, begin);
                unmapAliases(physicalAddress, physicalAddress + end - begin);
            }
            begin = end;
        }
    }

    private void clearEntries(long address, long size) {
        for (long page = address; page < address + size; page += GRANULE) {
            Table table = level3.get(page >>> 21);
            table.entries[(int) (page >>> 12) & (ENTRIES - 1)] = 0;
            table.dirty = true;
            opened.remove(page);
        }
        tlbStale = true;
        flush();
    }

    /**
     * Those whose page of the host stays, for the ones beside them, are cleared, for another mapping to find them zero.
     */
    private void unmapHostPages(long address, long size) {
        long[] hostPages = freeHostPages(address, size);
        if (hostPages[0] < hostPages[1]) {
            memory.unmap(hostPages[0], hostPages[1] - hostPages[0]);
        }
        clear(address, Math.min(hostPages[0], address + size));
        clear(Math.max(hostPages[1], address), address + size);
    }

    private void clear(long begin, long end) {
        if (begin < end) {
            memory.write(begin, new byte[(int) (end - begin)]);
        }
    }

    public void protect(long address, long size, int perms) {
        checkMapped(address, size);
        for (long page = address; page < address + size; page += GRANULE) {
            Table table = level3.get(page >>> 21);
            int index = (int) (page >>> 12) & (ENTRIES - 1);
            long entry = table.entries[index];
            table.entries[index] = closed(page, el0Page(entry & PHYSICAL_ADDRESS, perms) | entry & ALIASED);
            table.dirty = true;
            opened.remove(page);
        }
        tlbStale = true;
        flush();
    }

    /**
     * Whether mem_map mapped the page of the address: an abort at a page it did not is an access to unmapped memory,
     * the pages of EL1 included.
     */
    public boolean isMapped(long address) {
        return (entry(address) & EL0_MAPPING) != 0;
    }

    public boolean isMapped(long address, long size) {
        for (long page = address & -GRANULE; page < address + size; page += GRANULE) {
            if (!isMapped(page)) {
                return false;
            }
        }
        return true;
    }

    /**
     * Whether a page of mem_map that [address, address + size) is on is executable, open or closed.
     */
    public boolean holdsCode(long address, long size) {
        for (long page = address & -GRANULE; page < address + size; page += GRANULE) {
            long entry = entry(page);
            if ((entry & EL0_MAPPING) != 0 && ((entry & UXN) == 0 || (entry & CLOSED) != 0)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether EL0 may run the code at address: a page of mem_map, executable and open.
     */
    public boolean executable(long address) {
        return (entry(address) & (EL0_MAPPING | UXN)) == EL0_MAPPING;
    }

    /**
     * Whether EL0 faults reading, or writing, at address: no page of mem_map is there, or its permissions do not allow it.
     */
    public boolean denies(long address, boolean write) {
        long entry = entry(address);
        if ((entry & EL0_MAPPING) == 0) {
            return true;
        }
        long ap = entry & (3L << 6);
        return ap != AP_EL0_READ_WRITE && (write || ap != AP_EL0_READ);
    }

    private long entry(long address) {
        if (address < 0 || address >= ADDRESS_SPACE) {
            return 0;
        }
        Table table = level3.get(address >>> 21);
        return table == null ? 0 : table.entries[(int) (address >>> 12) & (ENTRIES - 1)];
    }

    private void flush() {
        ByteBuffer buffer = ByteBuffer.allocate(GRANULE).order(ByteOrder.LITTLE_ENDIAN);
        for (Table table : tables) {
            if (table.dirty) {
                buffer.clear();
                for (long entry : table.entries) {
                    buffer.putLong(entry);
                }
                memory.write(table.address, buffer.array());
                table.dirty = false;
            }
        }
        if (tlbStale) {
            memory.invalidateTlb();
            tlbStale = false;
        }
    }

}
