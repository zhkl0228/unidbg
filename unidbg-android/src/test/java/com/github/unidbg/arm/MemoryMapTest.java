package com.github.unidbg.arm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.FileChanges;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.pointer.UnidbgPointer;
import keystone.Keystone;
import keystone.KeystoneArchitecture;
import keystone.KeystoneMode;
import org.junit.Test;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Pages of one mapping that go alone, and others that take their place: what the pages around them hold stays. Pages with the content
 * of a file do the same, and leave the file as it is.
 */
public class MemoryMapTest {

    private static final long ADDRESS = 0x20000000L;
    private static final int PAGE = 0x1000;
    private static final int PAGES = 64;

    private interface Check {
        void run(Backend backend, Guest guest) throws IOException;
    }

    private static final class Guest {
        private final AndroidEmulator emulator;
        private final UnidbgPointer code;
        Guest(AndroidEmulator emulator) {
            this.emulator = emulator;
            this.code = emulator.getMemory().mmap(emulator.getPageSize(), UnicornConst.UC_PROT_ALL);
            boolean is64Bit = emulator.is64Bit();
            try (Keystone keystone = new Keystone(is64Bit ? KeystoneArchitecture.Arm64 : KeystoneArchitecture.Arm, is64Bit ? KeystoneMode.LittleEndian : KeystoneMode.Arm)) {
                code.write(keystone.assemble(is64Bit ?
                        "mov w0, #0; loop: ldr w3, [x1]; cbz w4, read; add w3, w3, w4; str w3, [x1]; read: add w0, w0, w3; add x1, x1, #0x1000; subs w2, w2, #1; b.ne loop; ret" :
                        "mov r0, #0; loop: ldr r3, [r1]; cmp r4, #0; addne r3, r3, r4; strne r3, [r1]; add r0, r0, r3; add r1, r1, #0x1000; subs r2, r2, #1; bne loop; bx lr").getMachineCode());
            }
        }
        /**
         * Adds up the first word of each page, after it has made it larger by addend.
         */
        int add(int first, int count, int addend) {
            Backend backend = emulator.getBackend();
            backend.reg_write(emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_X1 : ArmConst.UC_ARM_REG_R1, ADDRESS + (long) first * PAGE);
            backend.reg_write(emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_X2 : ArmConst.UC_ARM_REG_R2, count);
            backend.reg_write(emulator.is64Bit() ? Arm64Const.UC_ARM64_REG_X4 : ArmConst.UC_ARM_REG_R4, addend);
            return call(code.peer);
        }
        int sum(int first, int count) {
            return add(first, count, 0);
        }
        int call(long address) {
            return Module.emulateFunction(emulator, address).intValue();
        }
        /**
         * A function that returns the number, up to 255.
         */
        byte[] returnNumber(int number) {
            ByteBuffer code = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN);
            return emulator.is64Bit() ? code.putInt(0x52800000 | number << 5).putInt(0xd65f03c0).array() : code.putInt(0xe3a00000 | number).putInt(0xe12fff1e).array();
        }
    }

    private static void check(Check check) throws IOException {
        for (boolean is64Bit : new boolean[]{true, false}) {
            for (BackendFactory factory : TestBackends.of(is64Bit)) {
                AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
                try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
                    check.run(emulator.getBackend(), new Guest(emulator));
                } catch (AssertionError | RuntimeException e) {
                    throw new AssertionError(factory.getClass().getSimpleName() + (is64Bit ? ", 64-bit" : ", 32-bit"), e);
                }
            }
        }
    }

    private static void map(Backend backend, int first, int count) {
        backend.mem_map(ADDRESS + (long) first * PAGE, (long) count * PAGE, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE);
    }

    private static void unmap(Backend backend, int first, int count) {
        backend.mem_unmap(ADDRESS + (long) first * PAGE, (long) count * PAGE);
    }

    /**
     * Has each page begin with its number after base.
     */
    private static void fill(Backend backend, int first, int count, int base) {
        for (int i = first; i < first + count; i++) {
            backend.mem_write(ADDRESS + (long) i * PAGE, ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(base + i).array());
        }
    }

    private static int read(Backend backend, int page) {
        return ByteBuffer.wrap(backend.mem_read(ADDRESS + (long) page * PAGE, 4)).order(ByteOrder.LITTLE_ENDIAN).getInt();
    }

    private static void assertPages(Backend backend, Guest guest, int first, int count, int base) {
        int sum = 0;
        for (int i = first; i < first + count; i++) {
            assertEquals("page " + i, base + i, read(backend, i));
            sum += base + i;
        }
        assertEquals("pages from " + first, sum, guest.sum(first, count));
    }

    private static void assertZero(Backend backend, Guest guest, int first, int count) {
        for (int i = first; i < first + count; i++) {
            assertEquals("page " + i, 0, read(backend, i));
        }
        assertEquals("pages from " + first, 0, guest.sum(first, count));
    }

    private static void assertUnmapped(Backend backend, int page) {
        try {
            read(backend, page);
        } catch (BackendException e) {
            return;
        }
        fail("page " + page + " is mapped");
    }

    /**
     * @param offset where the pages begin in the file, whose first words count up from base
     */
    private static File createFile(int offset, int base) throws IOException {
        ByteBuffer content = ByteBuffer.allocate(offset + PAGES * PAGE).order(ByteOrder.LITTLE_ENDIAN);
        for (int i = 0; i < PAGES; i++) {
            content.putInt(offset + i * PAGE, base + i);
        }
        File file = File.createTempFile("pages", null);
        Files.write(file.toPath(), content.array());
        return file;
    }

    private static final int READ_WRITE = UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE;

    /**
     * The offsets are one where a page of any host begins, and one where a page of the guest does, but none of a Mac.
     */
    @Test
    public void file() throws IOException {
        for (int offset : new int[]{0x10000, 0x1000}) {
            File file = createFile(offset, 100);
            byte[] content = Files.readAllBytes(file.toPath());
            check((backend, guest) -> {
                backend.mem_map_file(ADDRESS, PAGES * PAGE, READ_WRITE, file, offset);
                assertPages(backend, guest, 0, PAGES, 100);
                fill(backend, 8, 8, 1000);
                assertPages(backend, guest, 8, 8, 1000);
                guest.add(8, 16, 1);
                assertPages(backend, guest, 0, 8, 100);
                assertPages(backend, guest, 8, 8, 1001);
                assertPages(backend, guest, 16, 8, 101);
                assertPages(backend, guest, 24, PAGES - 24, 100);
            });
            assertArrayEquals(content, Files.readAllBytes(file.toPath()));
            Files.delete(file.toPath()); // Windows refuses that while it is mapped
        }
    }

    /**
     * Two parts of a file, with pages of new memory between them that others of the file had before.
     */
    @Test
    public void partsOfFile() throws IOException {
        File file = createFile(0, 100);
        check((backend, guest) -> {
            long allocated = backend.getMemAllocatedSize();
            backend.mem_map_file(ADDRESS, 32 * PAGE, READ_WRITE, file, 0);
            backend.mem_map_file(ADDRESS + 32 * PAGE, 32 * PAGE, READ_WRITE, file, 16 * PAGE);
            assertPages(backend, guest, 0, 32, 100);
            assertPages(backend, guest, 32, 32, 84);
            fill(backend, 40, 1, 1000);
            assertPages(backend, guest, 24, 8, 100);

            unmap(backend, 16, 32);
            assertUnmapped(backend, 16);
            assertUnmapped(backend, 47);
            map(backend, 16, 32);
            assertZero(backend, guest, 16, 32);
            backend.mem_protect(ADDRESS + 4 * PAGE, 4 * PAGE, UnicornConst.UC_PROT_READ);
            backend.mem_protect(ADDRESS + 4 * PAGE, 4 * PAGE, READ_WRITE);
            assertPages(backend, guest, 0, 16, 100);
            assertPages(backend, guest, 48, 16, 84);

            unmap(backend, 0, PAGES);
            backend.mem_map_file(ADDRESS, PAGES * PAGE, READ_WRITE, file, 0);
            assertPages(backend, guest, 0, PAGES, 100);
            unmap(backend, 0, PAGES);
            assertTrue(backend.getMemAllocatedSize() - allocated < PAGES * PAGE);
        });
        Files.delete(file.toPath());
    }

    /**
     * A file that the memory differs from in some pages.
     */
    @Test
    public void changesOfFile() throws IOException {
        File file = createFile(0x4000, 100);
        byte[] content = Files.readAllBytes(file.toPath());
        FileChanges changes = new FileChanges() {
            @Override
            public boolean isChanged(long offset) {
                return offset % (3 * PAGE_SIZE) == 0;
            }
            @Override
            public void apply(long offset, ByteBuffer pages) {
                for (int page = 0; page < pages.capacity(); page += PAGE) {
                    if (isChanged((offset + page) & -PAGE_SIZE)) {
                        pages.putInt(page, pages.getInt(page) + 1000);
                    }
                }
            }
        };
        check((backend, guest) -> {
            backend.mem_map_file(ADDRESS, PAGES * PAGE, READ_WRITE, file, 0x4000, changes);
            unmap(backend, 40, 4); // before somebody has used it
            map(backend, 40, 4);
            backend.mem_protect(ADDRESS, 4 * PAGE, UnicornConst.UC_PROT_READ);
            assertEquals(1100 + 1101 + 1102 + 1103 + 104, guest.sum(0, 5)); // the guest is first
            guest.add(5, 1, 1);
            assertPages(backend, guest, 4, 1, 100);
            assertPages(backend, guest, 5, 1, 101);
            assertPages(backend, guest, 6, 6, 100);
            assertPages(backend, guest, 12, 4, 1100);
            assertEquals(1136, read(backend, 36)); // the host is first
            fill(backend, 51, 1, 0);
            assertPages(backend, guest, 48, 3, 1100);
            assertPages(backend, guest, 51, 1, 0);
            assertPages(backend, guest, 52, PAGES - 52 - 4, 100);
            assertZero(backend, guest, 40, 4);
        });
        assertArrayEquals(content, Files.readAllBytes(file.toPath()));
        Files.delete(file.toPath());
    }

    /**
     * Code of a file, some of which is written over after it has run.
     */
    @Test
    public void codeOfFile() throws IOException {
        check((backend, guest) -> {
            File file = File.createTempFile("code", null);
            file.deleteOnExit();
            Files.write(file.toPath(), Arrays.copyOf(guest.returnNumber(42), 0x10000));
            backend.mem_map_file(ADDRESS, 0x10000, UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_EXEC, file, 0);
            assertEquals(42, guest.call(ADDRESS));
            backend.mem_write(ADDRESS, guest.returnNumber(43));
            assertEquals(43, guest.call(ADDRESS));
            backend.mem_write(ADDRESS + 0x8000, guest.returnNumber(44));
            assertEquals(44, guest.call(ADDRESS + 0x8000));
        });
    }

    /**
     * Where the kernel of iOS has pages for each process: the last addresses of 36 bits.
     */
    @Test
    public void lastAddresses() throws IOException {
        check((backend, guest) -> {
            if (!guest.emulator.is64Bit()) {
                return;
            }
            long first = 0xfffff4000L, last = 0xfffffc000L;
            for (long address : new long[]{first, last}) {
                backend.mem_map(address, 0x4000, UnicornConst.UC_PROT_ALL);
            }
            backend.mem_write(first, guest.returnNumber(42));
            backend.mem_write(last + 0x3000, guest.returnNumber(43));
            assertEquals(42, guest.call(first));
            assertEquals(43, guest.call(last + 0x3000));
            assertArrayEquals(new byte[8], backend.mem_read(last, 8));
            backend.mem_unmap(first, 0x4000);
            assertEquals(43, guest.call(last + 0x3000));
        });
    }

    @Test
    public void middle() throws IOException {
        check((backend, guest) -> {
            map(backend, 0, PAGES);
            fill(backend, 0, PAGES, 100);
            assertPages(backend, guest, 0, PAGES, 100);
            unmap(backend, 16, 32);
            assertUnmapped(backend, 16);
            assertUnmapped(backend, 47);
            assertPages(backend, guest, 0, 16, 100);
            assertPages(backend, guest, 48, 16, 100);

            map(backend, 16, 8);
            map(backend, 24, 24);
            assertZero(backend, guest, 16, 32);
            fill(backend, 16, 32, 1000);
            assertPages(backend, guest, 0, 16, 100);
            assertPages(backend, guest, 16, 32, 1000);
            assertPages(backend, guest, 48, 16, 100);
        });
    }

    /**
     * Pages smaller than those a host may have, 16K on an Apple Silicon Mac.
     */
    @Test
    public void single() throws IOException {
        check((backend, guest) -> {
            map(backend, 0, 8);
            fill(backend, 0, 8, 100);
            for (int page = 1; page < 8; page += 2) {
                unmap(backend, page, 1);
            }
            for (int page = 0; page < 8; page += 2) {
                assertPages(backend, guest, page, 1, 100);
                assertUnmapped(backend, page + 1);
            }
            for (int page = 1; page < 8; page += 2) {
                map(backend, page, 1);
                assertZero(backend, guest, page, 1);
            }
            fill(backend, 1, 1, 1000);
            assertPages(backend, guest, 0, 1, 100);
            assertPages(backend, guest, 1, 1, 1000);
            assertPages(backend, guest, 2, 1, 100);
        });
    }

    /**
     * One unmap of the pages of several mappings, and of a part of the last.
     */
    @Test
    public void several() throws IOException {
        check((backend, guest) -> {
            for (int page = 0; page < PAGES; page += 16) {
                map(backend, page, 16);
            }
            fill(backend, 0, PAGES, 100);
            unmap(backend, 8, 48);
            assertUnmapped(backend, 8);
            assertUnmapped(backend, 55);
            assertPages(backend, guest, 0, 8, 100);
            assertPages(backend, guest, 56, 8, 100);
            map(backend, 8, 48);
            assertZero(backend, guest, 8, 48);
        });
    }

    @Test
    public void sizes() throws IOException {
        check((backend, guest) -> {
            map(backend, 0, PAGES);
            unmap(backend, 0, PAGES); // a backend that has page tables for the guest keeps those of the addresses
            long allocated = backend.getMemAllocatedSize(), resident = backend.getMemResidentSize();
            map(backend, 0, PAGES);
            assertEquals(allocated + PAGES * PAGE, backend.getMemAllocatedSize());
            fill(backend, 0, PAGES, 100);
            assertTrue(backend.getMemResidentSize() >= resident + PAGES * PAGE);
            unmap(backend, 16, 32);
            assertEquals(allocated + 32 * PAGE, backend.getMemAllocatedSize());
            unmap(backend, 0, 16);
            unmap(backend, 48, 16);
            assertEquals(allocated, backend.getMemAllocatedSize());
            assertEquals(resident, backend.getMemResidentSize());
        });
    }
}
