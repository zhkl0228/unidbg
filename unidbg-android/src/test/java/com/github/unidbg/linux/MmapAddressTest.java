package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.memory.MemoryMap;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.UnixEmulator;
import org.junit.Test;
import unicorn.UnicornConst;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/** What mmap and the loader place next to a mapping at a fixed address. */
public class MmapAddressTest {

    private static final int PROT = UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE;
    private static final int FIXED = AndroidElfLoader.MAP_FIXED | AndroidElfLoader.MAP_ANONYMOUS;

    private static AndroidEmulator create(AndroidResolver resolver) {
        return create(resolver, new Unicorn2Factory(true));
    }

    private static AndroidEmulator create(AndroidResolver resolver, BackendFactory factory) {
        AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(factory).build();
        emulator.getMemory().setLibraryResolver(resolver);
        return emulator;
    }

    @Test
    public void loadAfterFixedMapping() throws Exception {
        AndroidResolver resolver = new AndroidResolver(23);
        try (AndroidEmulator emulator = create(resolver)) {
            Memory memory = emulator.getMemory();
            int page = emulator.getPageSize();
            memory.mmap(page, PROT);
            memory.mmap2(0xc0000000L, page, PROT, FIXED, -1, 0);
            UnidbgPointer pointer = memory.mmap(8 * page, PROT);
            assertEquals(Memory.MMAP_BASE + page, pointer.peer);
            Module module = memory.load(resolver.resolveLibrary(emulator, "libm.so"), false);
            assertTrue(module.base >= pointer.peer + 8L * page);
        }
    }

    @Test
    public void loadAroundFixedMapping() throws Exception {
        AndroidResolver resolver = new AndroidResolver(23);
        try (AndroidEmulator emulator = create(resolver)) {
            Memory memory = emulator.getMemory();
            int page = emulator.getPageSize();
            long base = memory.mmap(page, PROT).peer;
            memory.mmap2(base + 4L * page, page, PROT, FIXED, -1, 0);
            Module module = memory.load(resolver.resolveLibrary(emulator, "libm.so"), false);
            assertTrue(module.base >= base + 5L * page);
        }
    }

    @Test
    public void mmapAroundFixedMapping() throws Exception {
        try (AndroidEmulator emulator = create(new AndroidResolver(23))) {
            Memory memory = emulator.getMemory();
            int page = emulator.getPageSize();
            memory.mmap(page, PROT);
            memory.mmap2(Memory.MMAP_BASE + 3L * page, page, PROT, FIXED, -1, 0);
            assertEquals(Memory.MMAP_BASE + page, memory.mmap(page, PROT).peer);
            assertEquals(Memory.MMAP_BASE + 4L * page, memory.mmap(2 * page, PROT).peer);
            assertEquals(Memory.MMAP_BASE + 6L * page, memory.mmap(page, PROT).peer);
        }
    }

    private static void checkInvalid(AndroidEmulator emulator, Module libc, String function, Object... args) {
        assertEquals(-1, libc.callFunction(emulator, function, args).intValue());
        long errno = libc.callFunction(emulator, "__errno").longValue();
        assertEquals(UnixEmulator.EINVAL, UnidbgPointer.pointer(emulator, emulator.is64Bit() ? errno : errno & 0xffffffffL).getInt(0));
    }

    private static void checkLengthsAndAddresses(boolean is64Bit) throws Exception {
        for (BackendFactory factory : TestBackends.of(is64Bit)) {
            AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
            try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
                AndroidResolver resolver = new AndroidResolver(23);
                Memory memory = emulator.getMemory();
                memory.setLibraryResolver(resolver);
                Module libc = memory.load(resolver.resolveLibrary(emulator, "libc.so"), true);
                int page = emulator.getPageSize();
                UnidbgPointer data = memory.mmap(2 * page, PROT);
                data.setInt(0, 7);
                checkInvalid(emulator, libc, "munmap", data, 0);
                checkInvalid(emulator, libc, "munmap", data.share(1), page);
                assertEquals(0, libc.callFunction(emulator, "mprotect", data, 0, UnicornConst.UC_PROT_NONE).intValue());
                checkInvalid(emulator, libc, "mprotect", data.share(1), page, UnicornConst.UC_PROT_NONE);
                assertEquals(0, libc.callFunction(emulator, "mincore", data, 0, data.share(page)).intValue());
                libc.callFunction(emulator, "memcpy", data.share(8), data, 4);
                assertEquals(7, data.getInt(8));
                assertEquals(0, data.getInt(page));
                assertEquals(0, libc.callFunction(emulator, "munmap", data, 1).intValue());
                assertTrue(memory.getMemoryMap().stream().noneMatch(map -> map.base == data.peer));
            }
        }
    }

    /** A length of 0 is of no page, and an address has to be that of one. */
    @Test
    public void lengthsAndAddresses32() throws Exception {
        checkLengthsAndAddresses(false);
    }

    @Test
    public void lengthsAndAddresses64() throws Exception {
        checkLengthsAndAddresses(true);
    }

    private static String describe(Memory memory, long base) {
        StringBuilder maps = new StringBuilder();
        for (MemoryMap map : memory.getMemoryMap()) {
            maps.append(String.format("%d+%d:%d ", (map.base - base) >> 12, map.size >> 12, map.prot));
        }
        return maps.toString().trim();
    }

    /** The guest protects and unmaps parts of mappings, several at once, and with a length of 0 none. */
    @Test
    public void partsOfMappings() throws Exception {
        for (BackendFactory factory : TestBackends.of(true)) {
            try (AndroidEmulator emulator = create(new AndroidResolver(23), factory)) {
                Memory memory = emulator.getMemory();
                int page = emulator.getPageSize();
                long base = 0x40000000L;
                memory.mmap2(base, 8 * page, UnicornConst.UC_PROT_NONE, FIXED, -1, 0);
                memory.mmap2(base + 8L * page, page, PROT, FIXED, -1, 0);
                memory.mmap2(base + 10L * page, 2 * page, PROT, FIXED, -1, 0);
                assertEquals(0, memory.mprotect(base + page, 0, PROT));
                assertEquals("0+8:0 8+1:3 10+2:3", describe(memory, base));
                assertEquals(0, memory.mprotect(base + 2L * page, 3 * page, PROT));
                assertEquals("0+2:0 2+3:3 5+3:0 8+1:3 10+2:3", describe(memory, base));
                UnidbgPointer.pointer(emulator, base + 2L * page).setInt(3L * page - 4, 7);
                assertEquals(0, memory.mprotect(base + 4L * page, page, UnicornConst.UC_PROT_READ));
                assertEquals(7, UnidbgPointer.pointer(emulator, base + 4L * page).getInt(page - 4L));
                assertEquals("0+2:0 2+2:3 4+1:1 5+3:0 8+1:3 10+2:3", describe(memory, base));
                memory.munmap(base + 3L * page, 8 * page);
                assertEquals("0+2:0 2+1:3 11+1:3", describe(memory, base));
            }
        }
    }

    /** As many as an app with hundreds of libraries has: each one keeps its own permissions. */
    @Test
    public void manyMappings() throws Exception {
        for (BackendFactory factory : TestBackends.of(true)) {
            AndroidResolver resolver = new AndroidResolver(23);
            try (AndroidEmulator emulator = create(resolver, factory)) {
                Memory memory = emulator.getMemory();
                int page = emulator.getPageSize(), count = 2500;
                Module libc = memory.load(resolver.resolveLibrary(emulator, "libc.so"), true);
                for (int i = 0; i < count; i++) {
                    memory.mmap2(0x40000000L + i * 2L * page, page, i % 100 == 0 ? PROT : UnicornConst.UC_PROT_READ, FIXED, -1, 0);
                }
                for (int i = 0; i < count; i += 100) {
                    UnidbgPointer pointer = UnidbgPointer.pointer(emulator, 0x40000000L + i * 2L * page);
                    libc.callFunction(emulator, "memset", pointer, 5, page);
                    assertEquals(factory.getClass().getSimpleName() + " " + i, 0x05050505, pointer.getInt(page - 4L));
                    assertEquals(0, pointer.getInt(2L * page));
                }
            }
        }
    }

}
