package com.github.unidbg.arm;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.arm.backend.BackendException;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.pointer.UnidbgPointer;
import keystone.Keystone;
import keystone.KeystoneArchitecture;
import keystone.KeystoneMode;
import org.junit.Test;
import unicorn.Arm64Const;
import unicorn.ArmConst;
import unicorn.UnicornConst;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

/**
 * Pages of one mapping that go alone, and others that take their place: what the pages around them hold stays.
 */
public class MemoryMapTest {

    private static final long ADDRESS = 0x20000000L;
    private static final int PAGE = 0x1000;
    private static final int PAGES = 64;

    private interface Check {
        void run(Backend backend, Guest guest);
    }

    /**
     * Code that adds up the first word of each page.
     */
    private interface Guest {
        long sum(int first, int count);
    }

    private static void check(Check check) throws IOException {
        for (boolean is64Bit : new boolean[]{true, false}) {
            for (BackendFactory factory : TestBackends.of(is64Bit)) {
                AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
                try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
                    Backend backend = emulator.getBackend();
                    UnidbgPointer code = emulator.getMemory().mmap(emulator.getPageSize(), UnicornConst.UC_PROT_ALL);
                    try (Keystone keystone = new Keystone(is64Bit ? KeystoneArchitecture.Arm64 : KeystoneArchitecture.Arm, is64Bit ? KeystoneMode.LittleEndian : KeystoneMode.Arm)) {
                        code.write(keystone.assemble(is64Bit ?
                                "mov w0, #0; loop: ldr w3, [x1]; add w0, w0, w3; add x1, x1, #0x1000; subs w2, w2, #1; b.ne loop; ret" :
                                "mov r0, #0; loop: ldr r3, [r1]; add r0, r0, r3; add r1, r1, #0x1000; subs r2, r2, #1; bne loop; bx lr").getMachineCode());
                    }
                    check.run(backend, (first, count) -> {
                        backend.reg_write(is64Bit ? Arm64Const.UC_ARM64_REG_X1 : ArmConst.UC_ARM_REG_R1, ADDRESS + (long) first * PAGE);
                        backend.reg_write(is64Bit ? Arm64Const.UC_ARM64_REG_X2 : ArmConst.UC_ARM_REG_R2, count);
                        return Module.emulateFunction(emulator, code.peer).intValue();
                    });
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
