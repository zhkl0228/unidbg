package com.github.unidbg.arm.backend.kvm;

import unicorn.UnicornConst;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The stage 1 translation tables of the guest, for the TCR_EL1 of create_kvm_cpu, a 4 KB granule and a T0SZ of 28: a level
 * 1 table of the 36-bit addresses, and under it a level 2 table for each 1 GB and a level 3 table for each 2 MB where a
 * page is mapped. A page maps to itself, Normal memory of attribute 0 of MAIR_EL1, with the permissions its mapping gives
 * EL0. An access to a page nothing maps, or that its permissions do not allow, is an abort the guest's EL1 takes with the
 * address in FAR_EL1, whatever the instruction.
 * <p>
 * The TLB never holds an entry that faults: only unmapping a page or changing its permissions leaves it a stale one, which
 * the guest then invalidates before it runs again.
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

    private Table level3(long address, boolean create) {
        int index1 = (int) (address >>> 30);
        Table table2 = level2.get(address >>> 30);
        if (table2 == null) {
            if (!create) {
                return null;
            }
            table2 = allocate();
            level2.put(address >>> 30, table2);
            level1.entries[index1] = table2.address | VALID;
            level1.dirty = true;
        }
        Table table3 = level3.get(address >>> 21);
        if (table3 == null) {
            if (!create) {
                return null;
            }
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
        checkRange(address, size);
        for (long page = address; page < address + size; page += GRANULE) {
            Table table = level3(page, true);
            int index = (int) (page >>> 12) & (ENTRIES - 1);
            if (table.entries[index] != 0) {
                throw new IllegalStateException("Page mapped already: address=0x" + Long.toHexString(page) + ", entry=0x" + Long.toHexString(table.entries[index]));
            }
            table.entries[index] = el0Page(page, perms);
            table.dirty = true;
        }
        flush();
    }

    /**
     * Maps pages only EL1 reaches: the exception vectors, which it runs, or the page of the trap's store, which no memory
     * region maps.
     */
    public void mapEl1(long address, long size, boolean code) {
        checkRange(address, size);
        for (long page = address; page < address + size; page += GRANULE) {
            Table table = level3(page, true);
            int index = (int) (page >>> 12) & (ENTRIES - 1);
            if (table.entries[index] != 0) {
                throw new IllegalStateException("Page mapped already: address=0x" + Long.toHexString(page) + ", entry=0x" + Long.toHexString(table.entries[index]));
            }
            table.entries[index] = page | NORMAL | UXN | (code ? AP_EL1_READ : PXN) | VALID;
            table.dirty = true;
        }
        flush();
    }

    private Table mappedTable(long page) {
        Table table = level3(page, false);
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
        }
        tlbStale = true;
        flush();
    }

    public void protect(long address, long size, int perms) {
        checkRange(address, size);
        for (long page = address; page < address + size; page += GRANULE) {
            Table table = mappedTable(page);
            table.entries[(int) (page >>> 12) & (ENTRIES - 1)] = el0Page(page, perms);
            table.dirty = true;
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
     * Whether EL0 may read, or write, at address: a page of mem_map whose permissions allow it.
     */
    public boolean allows(long address, boolean write) {
        long entry = entry(address);
        if ((entry & EL0_MAPPING) == 0) {
            return false;
        }
        long ap = entry & (3L << 6);
        return ap == AP_EL0_READ_WRITE || !write && ap == AP_EL0_READ;
    }

    private long entry(long address) {
        if (address < 0 || address >= ADDRESS_SPACE) {
            return 0;
        }
        Table table = level3(address & ~(GRANULE - 1L), false);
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
