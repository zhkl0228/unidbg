package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.UnixEmulator;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;

/**
 * The calls of the iOS library that take a path, and what is left of a file that is open.
 */
public class DarwinFileSystemTest {

    private static final int ENOTEMPTY = 66;

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    private Module module;
    private Emulator<DarwinFileIO> emulator;

    private void check(Runnable check) throws IOException {
        for (BackendFactory factory : new BackendFactory[]{new Unicorn2Factory(false), new DynarmicFactory(false)}) {
            try (Emulator<DarwinFileIO> emulator = DarwinEmulatorBuilder.for64Bit().setRootDir(folder.newFolder()).addBackendFactory(factory).build()) {
                this.emulator = emulator;
                Memory memory = emulator.getMemory();
                memory.setLibraryResolver(new DarwinResolver());
                module = memory.load(new File("src/test/resources/example_binaries/libpthread_join.dylib"));
                check.run();
            }
        }
    }

    private Number function(String symbolName, Object... args) {
        return module.findSymbolByName(symbolName, true).call(emulator, args);
    }

    private int call(String symbolName, Object... args) {
        return function(symbolName, args).intValue();
    }

    private void failed(int errno, String symbolName, Object... args) {
        assertEquals(symbolName, -1, call(symbolName, args));
        assertEquals(symbolName, errno, UnidbgPointer.pointer(emulator, function("___error")).getInt(0));
    }

    private int create(String path, String content) {
        int fd = call("_open", path, IOConstants.O_RDWR | IOConstants.O_CREAT | IOConstants.O_TRUNC, 0600);
        assertNotEquals(-1, fd);
        assertEquals(content.length(), call("_write", fd, content.getBytes(StandardCharsets.UTF_8), content.length()));
        return fd;
    }

    private String read(int fd, int count) {
        UnidbgPointer buffer = UnidbgPointer.pointer(emulator, function("_malloc", count));
        return new String(buffer.getByteArray(0, call("_read", fd, buffer, count)), StandardCharsets.UTF_8);
    }

    @Test
    public void errors() throws IOException {
        check(() -> {
            create("/tmp/file", "content");
            assertEquals(0, call("_mkdir", "/tmp/directory", 0700));
            failed(UnixEmulator.EEXIST, "_mkdir", "/tmp/directory", 0700);
            failed(UnixEmulator.ENOENT, "_unlink", "/tmp/missing");
            failed(UnixEmulator.EPERM, "_unlink", "/tmp/directory");
            failed(UnixEmulator.ENOENT, "_rmdir", "/tmp/missing");
            failed(UnixEmulator.ENOTDIR, "_rmdir", "/tmp/file");
            failed(UnixEmulator.ENOENT, "_rename", "/tmp/missing", "/tmp/file");
            failed(UnixEmulator.EISDIR, "_rename", "/tmp/file", "/tmp/directory");
            assertEquals(0, call("_rename", "/tmp/file", "/tmp/directory/file"));
            failed(ENOTEMPTY, "_rmdir", "/tmp/directory");
            assertEquals(0, call("_unlink", "/tmp/directory/file"));
            assertEquals(0, call("_rmdir", "/tmp/directory"));
            failed(UnixEmulator.ENOENT, "_rmdir", "/tmp/directory");
        });
    }

    @Test
    public void openFile() throws IOException {
        check(() -> {
            create("/tmp/file", "content");
            int old = call("_open", "/tmp/file", IOConstants.O_RDONLY);
            create("/tmp/other", "next");
            assertEquals(0, call("_rename", "/tmp/other", "/tmp/file"));
            assertEquals("cont", read(old, 4));
            int next = call("_open", "/tmp/file", IOConstants.O_RDONLY);
            assertEquals(0, call("_unlink", "/tmp/file"));
            assertEquals("next", read(next, 8));
            failed(UnixEmulator.ENOENT, "_open", "/tmp/file", IOConstants.O_RDONLY);

            create("/tmp/file", "content");
            int fd = create("/tmp/file", "new");
            assertEquals(3, call("_lseek", fd, 0, FileIO.SEEK_END));
        });
    }

    /** The attributes of a file follow it, and go with it when another one gets its name. */
    @Test
    public void attributes() throws IOException {
        check(() -> {
            create("/tmp/file", "content");
            assertEquals(0, call("_setxattr", "/tmp/file", "test", "value", 5, 0, 0));
            create("/tmp/other", "content");
            failed(UnixEmulator.EISDIR, "_rename", "/tmp/file", "/tmp");
            assertEquals(5, call("_getxattr", "/tmp/file", "test", null, 0, 0, 0));
            assertEquals(0, call("_rename", "/tmp/file", "/tmp/renamed"));
            assertEquals(5, call("_getxattr", "/tmp/renamed", "test", null, 0, 0, 0));
            assertEquals(0, call("_rename", "/tmp/other", "/tmp/renamed"));
            assertEquals(-1, call("_getxattr", "/tmp/renamed", "test", null, 0, 0, 0));
        });
    }

}
