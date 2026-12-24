package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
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
        AndroidEmulator emulator = AndroidEmulatorBuilder.for64Bit().addBackendFactory(new Unicorn2Factory(true)).build();
        emulator.getMemory().setLibraryResolver(resolver);
        return emulator;
    }

    @Test
    public void loadAfterFixedMapping() throws Exception {
        AndroidResolver resolver = new AndroidResolver(23);
        try (AndroidEmulator emulator = create(resolver)) {
            Memory memory = emulator.getMemory();
            int page = emulator.getPageAlign();
            memory.mmap(page, PROT);
            memory.mmap2(0xc0000000L, page, PROT, FIXED, -1, 0);
            UnidbgPointer pointer = memory.mmap(8 * page, PROT);
            assertEquals(Memory.MMAP_BASE + page, pointer.peer);
            Module module = memory.load(resolver.resolveLibrary(emulator, "libm.so"), false);
            assertTrue(module.base >= pointer.peer + 8L * page);
        }
    }

    @Test
    public void mmapAroundFixedMapping() throws Exception {
        try (AndroidEmulator emulator = create(new AndroidResolver(23))) {
            Memory memory = emulator.getMemory();
            int page = emulator.getPageAlign();
            memory.mmap(page, PROT);
            memory.mmap2(Memory.MMAP_BASE + 3L * page, page, PROT, FIXED, -1, 0);
            assertEquals(Memory.MMAP_BASE + page, memory.mmap(page, PROT).peer);
            assertEquals(Memory.MMAP_BASE + 4L * page, memory.mmap(2 * page, PROT).peer);
            assertEquals(Memory.MMAP_BASE + 6L * page, memory.mmap(page, PROT).peer);
        }
    }

}
