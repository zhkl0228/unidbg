package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.pointer.UnidbgPointer;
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
