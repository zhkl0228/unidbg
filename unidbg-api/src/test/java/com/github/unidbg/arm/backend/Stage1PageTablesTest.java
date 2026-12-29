package com.github.unidbg.arm.backend;

import org.junit.Test;
import unicorn.UnicornConst;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.Random;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Walks the tables as the CPU does, with a TLB, in the memory a host with pages of 4, 16 or 64 KB gives.
 */
public class Stage1PageTablesTest {

    private static final int PAGE = Stage1PageTables.GRANULE;
    private static final long TABLES = 0xf0800000L;
    /**
     * Pages on both sides of an address where another level 2 and another level 3 table begin.
     */
    private static final long BEGIN = 0x40000000L - 40 * PAGE;
    private static final int PAGES = 80;
    private static final int NONE = -1;
    /**
     * Memory that the host has already, where the pages of the host begin otherwise than those of the guest.
     */
    private static final long SHARED = 0x7000000000L;
    private static final int SHARED_PAGES = 24;

    private static class Host implements Stage1PageTables.HostMemory {
        final int pageSize;
        final Map<Long, byte[]> pages = new HashMap<>();
        final Map<Long, Long> tlb = new HashMap<>();
        final Map<Long, Long> physicalAddresses = new HashMap<>(); // of the pages that do not map to themselves
        final Map<Long, byte[]> memory = new HashMap<>(); // what the host has already, by its address
        long nextMemory = 2 * SHARED;
        Host(int pageSize) {
            this.pageSize = pageSize;
        }
        private void checkRange(long address, long size) {
            assertTrue(size > 0);
            assertEquals(0, address % pageSize);
            assertEquals(0, size % pageSize);
        }
        @Override
        public void map(long address, long size, long hostAddress) {
            checkRange(address, size);
            assertEquals(0, hostAddress % pageSize);
            for (long page = address; page < address + size; page += pageSize) {
                byte[] bytes = hostAddress == 0 ? new byte[pageSize] : memory.computeIfAbsent(hostAddress + page - address, _address -> new byte[pageSize]);
                assertNull("mapped twice: 0x" + Long.toHexString(page), pages.put(page, bytes));
            }
        }
        @Override
        public void setPhysicalAddress(long address, long size, long physicalAddress) {
            for (long page = 0; page < size; page += PAGE) {
                if (physicalAddress == address) {
                    assertNotNull(physicalAddresses.remove(address + page));
                } else {
                    assertNull(physicalAddresses.put(address + page, physicalAddress + page));
                }
            }
        }
        long getPhysicalAddress(long page) {
            return physicalAddresses.getOrDefault(page, page);
        }
        @Override
        public void unmap(long address, long size) {
            checkRange(address, size);
            for (long page = address; page < address + size; page += pageSize) {
                assertNotNull("not mapped: 0x" + Long.toHexString(page), pages.remove(page));
            }
        }
        @Override
        public void write(long address, byte[] bytes) {
            int offset = (int) (address % pageSize);
            assertTrue("in one page", offset + bytes.length <= pageSize);
            System.arraycopy(bytes, 0, pages.get(address - offset), offset, bytes.length);
        }
        byte[] read(long page) {
            int offset = (int) (page % pageSize);
            return Arrays.copyOfRange(pages.get(page - offset), offset, offset + PAGE);
        }
        @Override
        public void invalidateTlb() {
            tlb.clear();
        }
        private long entry(long table, long index) {
            return ByteBuffer.wrap(read(table)).order(ByteOrder.LITTLE_ENDIAN).getLong((int) (index & 511) * 8);
        }
        private long walk(long address) {
            long table = TABLES;
            for (int shift = 30; ; shift -= 9) {
                long entry = entry(table, address >>> shift);
                if ((entry & 1) == 0) {
                    return 0;
                }
                assertEquals("a table or a page", 3, entry & 3);
                if (shift == 12) {
                    return entry;
                }
                table = entry & 0xfffff000L;
            }
        }
        /**
         * The permissions EL0 has at the page, from the TLB when it is there, which keeps no entry that faults.
         */
        int access(long page) {
            Long cached = tlb.get(page);
            long entry = cached == null ? walk(page) : cached;
            if (entry == 0) {
                return NONE;
            }
            tlb.put(page, entry);
            assertEquals("maps to", getPhysicalAddress(page), entry & 0xffffff000L);
            assertTrue("in memory", pages.containsKey(getPhysicalAddress(page) & -pageSize));
            int perms = 0;
            switch ((int) (entry >>> 6) & 3) {
                case 1:
                    perms |= UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE;
                    break;
                case 3:
                    perms |= UnicornConst.UC_PROT_READ;
                    break;
            }
            return (entry & 1L << 54) == 0 ? perms | UnicornConst.UC_PROT_EXEC : perms;
        }
    }

    @Test
    public void changesOfPages() {
        for (int hostPageSize : new int[]{0x1000, 0x4000, 0x10000}) {
            for (int seed = 0; seed < 20; seed++) {
                changesOfPages(hostPageSize, new Random(seed), BEGIN);
                changesOfPages(hostPageSize, new Random(seed), Stage1PageTables.ALIASES + BEGIN); // memory of the host is there too
            }
        }
    }

    /**
     * What each page is to have.
     */
    private static class Expected {
        final long begin;
        final int[] perms = new int[PAGES];
        final byte[] contents = new byte[PAGES];
        final int[] sharedPages = new int[PAGES]; // which of those that the host shares, or NONE
        final byte[] sharedContents = new byte[SHARED_PAGES];
        Expected(long begin) {
            this.begin = begin;
            Arrays.fill(perms, NONE);
            Arrays.fill(sharedPages, NONE);
        }
        void map(int first, int count, int perms, int sharedPage) {
            for (int i = 0; i < count; i++) {
                this.perms[first + i] = perms;
                contents[first + i] = 0;
                sharedPages[first + i] = sharedPage == NONE ? NONE : sharedPage + i;
            }
        }
        byte getContent(int page) {
            return sharedPages[page] == NONE ? contents[page] : sharedContents[sharedPages[page]];
        }
        void setContent(int page, byte value) {
            if (sharedPages[page] == NONE) {
                contents[page] = value;
            } else {
                sharedContents[sharedPages[page]] = value;
            }
        }
    }

    /**
     * Maps, protects and unmaps at random.
     */
    private void changesOfPages(int hostPageSize, Random random, long begin) {
        Host host = new Host(hostPageSize);
        Stage1PageTables tables = new Stage1PageTables(host, hostPageSize, TABLES);
        Expected expected = new Expected(begin);
        for (int i = 0; i < 400; i++) {
            int first = random.nextInt(PAGES);
            int count = 1 + random.nextInt(Math.min(PAGES - first, random.nextInt(4) == 0 ? PAGES : 6));
            int perms = random.nextInt(8);
            long address = begin + (long) first * PAGE;
            long size = (long) count * PAGE;
            int mapped = 0;
            for (int page = first; page < first + count; page++) {
                mapped += expected.perms[page] == NONE ? 0 : 1;
            }
            switch (random.nextInt(5)) {
                case 0:
                    if (mapped > 0) {
                        assertRefused(() -> tables.map(address, size, perms));
                        break;
                    }
                    tables.map(address, size, perms);
                    expected.map(first, count, perms, NONE);
                    break;
                case 1:
                    int sharedPage = random.nextInt(SHARED_PAGES - Math.min(count, SHARED_PAGES) + 1);
                    if (mapped > 0 || count > SHARED_PAGES) {
                        assertRefused(() -> tables.map(begin, (long) PAGES * PAGE + (1L << 36), perms, SHARED, true));
                        break;
                    }
                    tables.map(address, size, perms, SHARED + (long) (3 + sharedPage) * PAGE, true);
                    expected.map(first, count, perms, sharedPage);
                    break;
                case 2:
                    long hostAddress = host.nextMemory + (long) random.nextInt(3) * PAGE;
                    if (mapped > 0) {
                        assertRefused(() -> tables.map(address, size, perms, hostAddress, false));
                        break;
                    }
                    tables.map(address, size, perms, hostAddress, false);
                    host.nextMemory += 0x1000000;
                    expected.map(first, count, perms, NONE);
                    break;
                case 3:
                    if (mapped < count) {
                        assertRefused(() -> tables.protect(address, size, perms));
                        break;
                    }
                    tables.protect(address, size, perms);
                    Arrays.fill(expected.perms, first, first + count, perms);
                    break;
                default:
                    if (mapped < count) {
                        assertRefused(() -> tables.unmap(address, size));
                        break;
                    }
                    tables.unmap(address, size);
                    Arrays.fill(expected.perms, first, first + count, NONE);
                    break;
            }
            check(host, tables, expected, (byte) (1 + i % 100));
        }
        for (int page = 0; page < PAGES; page++) {
            if (expected.perms[page] != NONE) {
                tables.unmap(begin + (long) page * PAGE, PAGE);
                expected.perms[page] = NONE;
            }
        }
        check(host, tables, expected, (byte) 0);
        assertTrue("shared memory is left", host.pages.keySet().stream().noneMatch(address -> address >= Stage1PageTables.ALIASES));
    }

    private static void assertRefused(Runnable change) {
        try {
            change.run();
        } catch (BackendException e) {
            return;
        }
        fail("changed pages that are mapped already, or not mapped");
    }

    /**
     * Fills the pages with another value too.
     */
    private void check(Host host, Stage1PageTables tables, Expected expected, byte value) {
        boolean[] held = new boolean[PAGES * PAGE / host.pageSize + 2];
        for (int i = 0; i < PAGES; i++) {
            long page = expected.begin + (long) i * PAGE;
            int perms = expected.perms[i];
            assertEquals(perms != NONE, tables.isMapped(page));
            boolean writable = perms != NONE && (perms & UnicornConst.UC_PROT_WRITE) != 0;
            boolean readable = writable || perms != NONE && (perms & UnicornConst.UC_PROT_READ) != 0;
            assertEquals(!readable, tables.denies(page, false));
            assertEquals(!writable, tables.denies(page + PAGE - 1, true));
            assertEquals(perms != NONE && (perms & UnicornConst.UC_PROT_EXEC) != 0, tables.executable(page));
            assertEquals(writable ? perms | UnicornConst.UC_PROT_READ : perms, host.access(page));
            if (perms != NONE) {
                long physicalAddress = host.getPhysicalAddress(page);
                byte[] bytes = new byte[PAGE];
                Arrays.fill(bytes, expected.getContent(i));
                assertTrue("contents of page " + i, Arrays.equals(bytes, host.read(physicalAddress)));
                Arrays.fill(bytes, (byte) (value + i));
                host.write(physicalAddress, bytes);
                expected.setContent(i, (byte) (value + i));
                if (physicalAddress == page) {
                    held[(int) (page / host.pageSize - expected.begin / host.pageSize)] = true;
                }
            }
        }
        for (int i = 0; i < held.length; i++) {
            long hostPage = (expected.begin / host.pageSize + i) * host.pageSize;
            assertEquals("memory of 0x" + Long.toHexString(hostPage), held[i], host.pages.containsKey(hostPage));
        }
    }

    /**
     * EL0 reaches no page of EL1, which none of mem_map can take.
     */
    @Test
    public void pagesOfEl1() {
        Host host = new Host(0x4000);
        Stage1PageTables tables = new Stage1PageTables(host, host.pageSize, TABLES);
        host.map(0xf0000000L, 0x4000, 0);
        tables.mapEl1(0xf0000000L, 0x4000, true);
        assertEquals(0, host.access(0xf0000000L) & UnicornConst.UC_PROT_EXEC);
        assertFalse(tables.isMapped(0xf0000000L));
        assertTrue(tables.denies(0xf0000000L, false));
        assertRefused(() -> tables.map(0xf0003000L, 0x2000, UnicornConst.UC_PROT_ALL));
        assertEquals(NONE, host.access(0xf0004000L));
        assertRefused(() -> tables.unmap(0xf0000000L, 0x1000));
    }

    @Test
    public void addressesPastTheTables() {
        Host host = new Host(0x4000);
        Stage1PageTables tables = new Stage1PageTables(host, host.pageSize, TABLES);
        assertRefused(() -> tables.map(1L << 36, PAGE, UnicornConst.UC_PROT_ALL));
        assertRefused(() -> tables.map(0x1800, PAGE, UnicornConst.UC_PROT_ALL));
        assertRefused(() -> tables.map(0x1000, PAGE, UnicornConst.UC_PROT_READ, SHARED + 0x800, false));
        assertFalse(tables.isMapped(1L << 36));
        assertFalse(tables.isMapped(0xffffff80001fc000L));
        tables.map(Stage1PageTables.ALIASES - PAGE, 2 * PAGE, UnicornConst.UC_PROT_READ);
        assertTrue(tables.isMapped(Stage1PageTables.ALIASES - PAGE, 2 * PAGE));
        tables.map((1L << 36) - PAGE, PAGE, UnicornConst.UC_PROT_READ, SHARED, false);
        assertTrue(tables.isMapped((1L << 36) - 1));
        assertFalse(tables.isMapped((1L << 36) - 8, 16));
    }
}
