package com.github.unidbg.arm.backend.kvm;

import unicorn.UnicornConst;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.LongUnaryOperator;

/**
 * The stage 1 translation tables of the guest, for the TCR_EL1 of create_kvm_cpu, a 4 KB granule and a T0SZ of 28: a level
 * 1 table of the 36-bit addresses, and under it a level 2 table for each 1 GB and a level 3 table for each 2 MB where a
 * page is mapped. A page maps to itself, Normal memory of attribute 0 of MAIR_EL1, with the permissions its mapping gives
 * EL0. An access to a page nothing maps, or that its permissions do not allow, is an abort the guest's EL1 takes with the
 * address in FAR_EL1, whatever the instruction.
 * <p>
 * An executable page that code run by steps is on is closed while the code does not run by steps: EL0 takes an
 * instruction abort fetching from it, which opens it, see {@link #setClosing(long[])}.
 * <p>
 * The TLB never holds an entry that faults: only unmapping a page, changing its permissions, or opening or closing it
 * leaves it a stale one, which the guest then invalidates before it runs again.
 */
public class Stage1PageTables {

    /**
     * Where the tables live, which EL0 does not see, and how the guest learns of a stale TLB.
     */
    public interface TableMemory {
        /**
         * Maps size bytes at address for tables.
         */
        void map(long address, long size);
        void write(long address, byte[] bytes);
        void invalidateTlb();
    }

    public static final int GRANULE = 0x1000;
    private static final int ENTRIES = GRANULE / 8;
    private static final long ADDRESS_SPACE = 1L << 36;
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

    private static class Table {
        final long address;
        final long[] entries = new long[ENTRIES];
        boolean dirty = true;
        Table(long address) {
            this.address = address;
        }
    }

    private final TableMemory memory;
    private final Table level1;
    private final Map<Long, Table> level2 = new HashMap<>(); // by the address >> 30
    private final Map<Long, Table> level3 = new HashMap<>(); // by the address >> 21
    private final List<Table> tables = new ArrayList<>();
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
     * @param address the level 1 table, which TTBR0_EL1 holds, with the memory of the others after it
     */
    public Stage1PageTables(TableMemory memory, long address) {
        this.memory = memory;
        this.next = address;
        this.end = address;
        this.level1 = allocate();
        flush();
    }

    private Table allocate() {
        if (next == end) {
            memory.map(end, CHUNK);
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
            throw new IllegalArgumentException("Not pages of the 36-bit addresses: address=0x" + Long.toHexString(address) + ", size=0x" + Long.toHexString(size));
        }
    }

    /**
     * The entry of a page EL0 reaches with perms: Linux's for arm64, which has no page EL0 may write but not read, makes
     * one of PROT_WRITE alone readable too.
     */
    private static long el0Page(long address, int perms) {
        long entry = address | NORMAL | PXN | EL0_MAPPING | VALID;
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

    public void map(long address, long size, int perms) {
        mapPages(address, size, page -> closed(page, el0Page(page, perms)));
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
     * Maps pages only EL1 reaches: the exception vectors, which it runs, or the page of the trap's store, which no memory
     * region maps.
     */
    public void mapEl1(long address, long size, boolean code) {
        mapPages(address, size, page -> page | NORMAL | UXN | (code ? AP_EL1_READ : PXN) | VALID);
    }

    private void mapPages(long address, long size, LongUnaryOperator entryOf) {
        checkRange(address, size);
        for (long page = address; page < address + size; page += GRANULE) {
            Table table = level3(page);
            int index = (int) (page >>> 12) & (ENTRIES - 1);
            if (table.entries[index] != 0) {
                throw new IllegalStateException("Page mapped already: address=0x" + Long.toHexString(page) + ", entry=0x" + Long.toHexString(table.entries[index]));
            }
            table.entries[index] = entryOf.applyAsLong(page);
            table.dirty = true;
        }
        flush();
    }

    private Table mappedTable(long page) {
        Table table = level3.get(page >>> 21);
        if (table == null || (table.entries[(int) (page >>> 12) & (ENTRIES - 1)] & EL0_MAPPING) == 0) {
            throw new IllegalStateException("Page not mapped: address=0x" + Long.toHexString(page));
        }
        return table;
    }

    public void unmap(long address, long size) {
        checkRange(address, size);
        for (long page = address; page < address + size; page += GRANULE) {
            Table table = mappedTable(page);
            table.entries[(int) (page >>> 12) & (ENTRIES - 1)] = 0;
            table.dirty = true;
            opened.remove(page);
        }
        tlbStale = true;
        flush();
    }

    public void protect(long address, long size, int perms) {
        checkRange(address, size);
        for (long page = address; page < address + size; page += GRANULE) {
            Table table = mappedTable(page);
            table.entries[(int) (page >>> 12) & (ENTRIES - 1)] = closed(page, el0Page(page, perms));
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
