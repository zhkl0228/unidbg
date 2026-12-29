package com.github.unidbg.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.TestBackends;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.linux.android.AndroidEmulatorBuilder;
import com.github.unidbg.linux.android.AndroidResolver;
import com.github.unidbg.linux.file.ByteArrayFileIO;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.pointer.UnidbgPointer;
import org.junit.Test;
import unicorn.UnicornConst;

import java.io.IOException;
import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

/**
 * Memory given back with MADV_DONTNEED: jemalloc gives it to calloc, which does not clear it.
 */
public class MadviseTest {

    private static final int PROT = UnicornConst.UC_PROT_READ | UnicornConst.UC_PROT_WRITE;
    private static final int MADV_DONTNEED = 4;

    private AndroidEmulator emulator;
    private Module libc;

    private interface Check {
        void run() throws IOException;
    }

    private void check(boolean is64Bit, Check check) throws IOException {
        for (BackendFactory factory : TestBackends.of(is64Bit)) {
            AndroidEmulatorBuilder builder = is64Bit ? AndroidEmulatorBuilder.for64Bit() : AndroidEmulatorBuilder.for32Bit();
            try (AndroidEmulator emulator = builder.addBackendFactory(factory).build()) {
                this.emulator = emulator;
                AndroidResolver resolver = new AndroidResolver(23);
                Memory memory = emulator.getMemory();
                memory.setLibraryResolver(resolver);
                libc = memory.load(resolver.resolveLibrary(emulator, "libc.so"), true);
                check.run();
            }
        }
    }

    private UnidbgPointer call(String function, Object... args) {
        long result = libc.callFunction(emulator, function, args).longValue();
        return UnidbgPointer.pointer(emulator, emulator.is64Bit() ? result : result & 0xffffffffL);
    }

    private static byte[] filled(int size, int value) {
        byte[] data = new byte[size];
        Arrays.fill(data, (byte) value);
        return data;
    }

    private void checkCalloc() {
        int size = 222056;
        UnidbgPointer[] blocks = new UnidbgPointer[16];
        for (int i = 0; i < blocks.length; i++) {
            blocks[i] = call("malloc", size);
            blocks[i].write(filled(size, 0xff));
        }
        for (UnidbgPointer block : blocks) {
            libc.callFunction(emulator, "free", block);
        }
        for (int i = 0; i < blocks.length; i++) {
            UnidbgPointer block = call("calloc", 1, size);
            assertArrayEquals("block " + i, new byte[size], block.getByteArray(0, size));
        }
    }

    @Test
    public void calloc32() throws IOException {
        check(false, this::checkCalloc);
    }

    @Test
    public void calloc64() throws IOException {
        check(true, this::checkCalloc);
    }

    /** Only the pages given back read as zero, also where mprotect split the mapping. */
    @Test
    public void pages() throws IOException {
        check(true, () -> {
            int page = emulator.getPageSize();
            UnidbgPointer data = emulator.getMemory().mmap(5 * page, PROT);
            data.write(filled(5 * page, 0x11));
            assertEquals(0, libc.callFunction(emulator, "mprotect", data.share(2L * page), page, UnicornConst.UC_PROT_READ).intValue());
            assertEquals(0, libc.callFunction(emulator, "madvise", data.share(page), 2 * page + 1, MADV_DONTNEED).intValue());
            assertArrayEquals(filled(page, 0x11), data.getByteArray(0, page));
            assertArrayEquals(new byte[3 * page], data.getByteArray(page, 3 * page));
            assertArrayEquals(filled(page, 0x11), data.getByteArray(4L * page, page));
            assertEquals(0, libc.callFunction(emulator, "madvise", data, 0, MADV_DONTNEED).intValue());
            assertArrayEquals(filled(page, 0x11), data.getByteArray(0, page));
        });
    }

    /** What the runtime of Android does with the part of the stack of the main thread that is not in use. */
    @Test
    public void stack() throws IOException {
        check(true, () -> {
            int page = emulator.getPageSize();
            UnidbgPointer unused = UnidbgPointer.pointer(emulator, Memory.STACK_BASE - 64L * page);
            unused.write(filled(3 * page, 0x33));
            assertEquals(0, libc.callFunction(emulator, "madvise", unused.share(page), page, MADV_DONTNEED).intValue());
            assertArrayEquals(filled(page, 0x33), unused.getByteArray(0, page));
            assertArrayEquals(new byte[page], unused.getByteArray(page, page));
            assertArrayEquals(filled(page, 0x33), unused.getByteArray(2L * page, page));
        });
    }

    /** The memory of a file has its content afterwards. */
    @Test
    public void file() throws IOException {
        check(true, () -> {
            String path = "/data/local/tmp/madvise";
            int page = emulator.getPageSize();
            emulator.getSyscallHandler().addIOResolver((emulator, pathname, oflags) -> path.equals(pathname) ?
                    FileResult.success(new ByteArrayFileIO(oflags, pathname, filled(2 * page, 0x22))) : null);
            int fd = libc.callFunction(emulator, "open", path, 0).intValue();
            UnidbgPointer data = call("mmap", 0, 2 * page, UnicornConst.UC_PROT_READ, 2, fd, 0);
            assertEquals(0, libc.callFunction(emulator, "madvise", data, 2 * page, MADV_DONTNEED).intValue());
            assertArrayEquals(filled(2 * page, 0x22), data.getByteArray(0, 2 * page));
        });
    }

}
