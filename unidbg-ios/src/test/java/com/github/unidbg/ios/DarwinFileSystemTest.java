package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.Module;
import com.github.unidbg.arm.backend.BackendFactory;
import com.github.unidbg.arm.backend.DynarmicFactory;
import com.github.unidbg.arm.backend.Unicorn2Factory;
import com.github.unidbg.file.FileIO;
import com.github.unidbg.file.UnidbgFileFilter;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.file.ios.IOConstants;
import com.github.unidbg.ios.file.SocketIO;
import com.github.unidbg.ios.struct.Dirent;
import com.github.unidbg.ios.struct.kernel.Stat64;
import com.github.unidbg.memory.Memory;
import com.github.unidbg.pointer.UnidbgPointer;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import org.apache.commons.io.FileUtils;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assume.assumeNoException;

/**
 * The calls of the iOS library that take a path, and what is left of a file that is open.
 */
public class DarwinFileSystemTest {

    private static final int ENOTEMPTY = 66;

    @Rule
    public final TemporaryFolder folder = new TemporaryFolder();

    private Module module;
    private Emulator<DarwinFileIO> emulator;

    private interface Check {
        void run() throws IOException;
    }

    private void check(Check check) throws IOException {
        for (BackendFactory factory : new BackendFactory[]{new Unicorn2Factory(false), new DynarmicFactory(false)}) {
            check(factory, folder.newFolder(), check);
        }
    }

    private void check(BackendFactory factory, File rootDir, Check check) throws IOException {
        try (Emulator<DarwinFileIO> emulator = DarwinEmulatorBuilder.for64Bit().setRootDir(rootDir).addBackendFactory(factory).build()) {
            this.emulator = emulator;
            Memory memory = emulator.getMemory();
            memory.setLibraryResolver(new DarwinResolver());
            module = memory.load(new File("src/test/resources/example_binaries/libpthread_join.dylib"));
            check.run();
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

    /** A file that unidbg has itself is no directory either. */
    @Test
    public void openSystemFileAsDirectory() throws IOException {
        check(() -> {
            String path = "/System/Library/CoreServices/SystemVersion.plist";
            assertNotEquals(-1, call("_open", path, IOConstants.O_RDONLY));
            failed(UnixEmulator.ENOTDIR, "_open", path + "/", IOConstants.O_RDONLY);
            failed(UnixEmulator.ENOTDIR, "_open", path, IOConstants.O_RDONLY | IOConstants.O_DIRECTORY);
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

    private Stat64 stat(String symbolName, String path) {
        UnidbgPointer buffer = UnidbgPointer.pointer(emulator, function("_malloc", 0x100));
        assertEquals(path, 0, call(symbolName, path, buffer));
        return new Stat64(buffer);
    }

    private void checkStat(String path, int mode, int uid, int gid, int flags) {
        Stat64 stat = stat("_stat", path);
        assertEquals(path, Integer.toOctalString(mode), Integer.toOctalString(stat.st_mode & 0xffff));
        assertEquals(path, uid, stat.st_uid);
        assertEquals(path, gid, stat.st_gid);
        assertEquals(path, flags, stat.st_flags);
    }

    private static String[] getAttributeFiles(File dir) {
        String[] names = dir.list((parent, name) -> name.startsWith(UnidbgFileFilter.UNIDBG_PREFIX));
        Arrays.sort(Objects.requireNonNull(names));
        return names;
    }

    /** They are there for the next emulator with the directory, and go with the file. */
    @Test
    public void keptAttributes() throws IOException {
        File rootDir = folder.newFolder();
        File directory = new File(rootDir, "tmp/directory");
        check(new Unicorn2Factory(false), rootDir, () -> {
            assertEquals(0, call("_mkdir", "/tmp/directory", 0755));
            Files.write(new File(directory, "file").toPath(), new byte[5]);
            checkStat("/tmp/directory/file", IO.S_IFREG | 0644, 0, 0, 0);
            assertArrayEquals(new String[0], getAttributeFiles(directory));

            assertEquals(0, call("_chown", "/tmp/directory/file", 501, -1));
            assertEquals(0, call("_chown", "/tmp/directory/file", -1, 20));
            assertEquals(0, call("_chmod", "/tmp/directory/file", 0));
            assertEquals(0, call("_chflags", "/tmp/directory/file", 0x8000));
            assertEquals(0, call("_setxattr", "/tmp/directory/file", "test", "value", 5, 0, 0));
            assertEquals(0, call("_rename", "/tmp/directory/file", "/tmp/directory/renamed"));
            assertEquals(0, call("_chown", "/tmp/directory", 501, 502));
            assertEquals(0, call("_mkdir", "/tmp/directory/new", 0700));
            assertEquals(3, getAttributeFiles(directory).length + getAttributeFiles(new File(directory, "new")).length);
        });
        check(new DynarmicFactory(false), rootDir, () -> {
            checkStat("/tmp/directory/renamed", IO.S_IFREG, 501, 20, 0x8000);
            assertEquals(5, call("_getxattr", "/tmp/directory/renamed", "test", null, 0, 0, 0));
            checkStat("/tmp/directory", IO.S_IFDIR | 0755, 501, 502, 0);
            checkStat("/tmp/directory/new", IO.S_IFDIR | 0700, 0, 502, 0); // which has the group of the directory

            assertEquals(0, call("_unlink", "/tmp/directory/renamed"));
            assertArrayEquals(new String[]{UnidbgFileFilter.UNIDBG_PREFIX + ".json"}, getAttributeFiles(directory));
            assertEquals(0, call("_rmdir", "/tmp/directory/new"));
            assertEquals(0, call("_rmdir", "/tmp/directory"));
        });
    }

    /** The file of a socket is still one for the next emulator, but nobody answers there. */
    @Test
    public void keptSocket() throws IOException {
        File rootDir = folder.newFolder();
        byte[] address = "\0\1/tmp/socket".getBytes(StandardCharsets.UTF_8); // a sockaddr_un
        check(new Unicorn2Factory(false), rootDir, () -> {
            int server = call("_socket", SocketIO.AF_LOCAL, SocketIO.SOCK_STREAM, 0);
            assertEquals(0, call("_bind", server, address, address.length));
            assertEquals(0, call("_listen", server, 1));
            assertEquals(0, call("_connect", call("_socket", SocketIO.AF_LOCAL, SocketIO.SOCK_STREAM, 0), address, address.length));
            assertEquals(0, call("_chmod", "/tmp/socket", 0600));
            checkStat("/tmp/socket", IO.S_IFSOCK | 0600, 0, 0, 0);
        });
        check(new DynarmicFactory(false), rootDir, () -> {
            checkStat("/tmp/socket", IO.S_IFSOCK | 0600, 0, 0, 0);
            int fd = call("_socket", SocketIO.AF_LOCAL, SocketIO.SOCK_STREAM, 0);
            failed(DarwinSyscall.ECONNREFUSED, "_connect", fd, address, address.length);
            failed(DarwinSyscall.EADDRINUSE, "_bind", fd, address, address.length);
            failed(DarwinSyscall.EOPNOTSUPP, "_open", "/tmp/socket", IOConstants.O_RDWR);
            assertEquals(0, call("_unlink", "/tmp/socket"));
            assertEquals(0, call("_bind", fd, address, address.length));
            create("/tmp/file", "content");
            assertEquals(0, call("_rename", "/tmp/file", "/tmp/socket"));
            assertEquals(IO.S_IFREG, stat("_stat", "/tmp/socket").st_mode & 0xf000);
            failed(38, "_connect", fd, address, address.length); // ENOTSOCK
        });
    }

    /** Before there was a mode in it that stat gives, such a file had 0 for what was never set. */
    @Test
    public void attributesWithoutMode() throws IOException {
        check(() -> {
            File tmp = new File(emulator.getFileSystem().getRootDir(), "tmp");
            Files.write(new File(tmp, "file").toPath(), new byte[5]);
            Files.write(new File(tmp, UnidbgFileFilter.UNIDBG_PREFIX + "_file.json").toPath(),
                    "{\"flags\":0,\"gid\":0,\"mode\":0,\"uid\":0,\"xattr\":{\"test\":\"dmFsdWU=\"}}".getBytes(StandardCharsets.UTF_8));
            checkStat("/tmp/file", IO.S_IFREG | 0644, 0, 0, 0);
            assertEquals(5, call("_getxattr", "/tmp/file", "test", null, 0, 0, 0));
            assertEquals(0, call("_access", "/tmp/file", 1));
        });
    }

    /** The host knows nothing of the attributes when it deletes a file: the next one of the name does not get them. */
    @Test
    public void attributesOfDeletedFile() throws IOException {
        check(() -> {
            Path tmp = new File(emulator.getFileSystem().getRootDir(), "tmp").toPath();
            for (String name : new String[]{"made", "renamed"}) {
                Files.write(tmp.resolve(name), new byte[5]);
                assertEquals(0, call("_chmod", "/tmp/" + name, 0600));
                Files.delete(tmp.resolve(name));
            }
            assertEquals(2, getAttributeFiles(tmp.toFile()).length);

            assertEquals(0, call("_mkdir", "/tmp/made", 0755));
            checkStat("/tmp/made", IO.S_IFDIR | 0755, 0, 0, 0);
            Files.write(tmp.resolve("file"), new byte[5]);
            assertEquals(0, call("_rename", "/tmp/file", "/tmp/renamed"));
            checkStat("/tmp/renamed", IO.S_IFREG | 0644, 0, 0, 0);
        });
    }

    private void sameFile(String... paths) {
        long number = stat("_stat", paths[0]).st_ino;
        for (String path : paths) {
            assertEquals(path, number, stat("_stat", path).st_ino);
        }
    }

    /** /var, /etc and /tmp are the same directories as those in /private. */
    @Test
    public void otherNames() throws IOException {
        File rootDir = folder.newFolder();
        for (String path : new String[]{"private/var/mobile/own", "var/mobile/plain", "private/etc/own", "etc/plain", "private/var/tmp/own", "var/tmp/plain"}) {
            FileUtils.writeStringToFile(new File(rootDir, path), path, StandardCharsets.UTF_8); // a harness may have them in both
        }
        check(new DynarmicFactory(false), rootDir, () -> {
            for (String name : new String[]{"own", "plain"}) {
                sameFile("/var/mobile/" + name, "/private/var/mobile/" + name);
                sameFile("/etc/" + name, "/private/etc/" + name);
                sameFile("/tmp/" + name, "/var/tmp/" + name, "/private/var/tmp/" + name);
            }
            assertEquals("private/etc/own", read(call("_open", "/etc/own", IOConstants.O_RDONLY), 100));

            create("/private/var/mobile/new", "content");
            sameFile("/var/mobile/new", "/private/var/mobile/new");
            create("/tmp/new", "content");
            sameFile("/tmp/new", "/var/tmp/new", "/private/var/tmp/new");
            assertEquals(0, call("_mkdir", "/var/directory", 0700));
            failed(UnixEmulator.EEXIST, "_mkdir", "/private/var/directory", 0700);
            assertEquals(0, call("_rename", "/private/var/directory", "/private/var/tmp/moved"));
            assertEquals(0, call("_rename", "/var/mobile/new", "/tmp/moved/file"));
            sameFile("/tmp/moved/file", "/private/var/tmp/moved/file");
            assertEquals(0, call("_unlink", "/var/tmp/moved/file"));
            UnidbgPointer buffer = UnidbgPointer.pointer(emulator, function("_malloc", 0x100));
            for (String missing : new String[]{"/tmp/moved/file", "/var/directory", "/private/var/directory", "/var/mobile/new/x", "/private/x", "/private/tmp/new", "/various", "/etc/x"}) {
                failed(UnixEmulator.ENOENT, "_stat", missing, buffer);
            }
        });
    }

    /** Those that the host makes. The guest makes its own in DarwinLinksTest. */
    @Test
    public void links() throws IOException {
        check(() -> {
            Path tmp = new File(emulator.getFileSystem().getRootDir(), "tmp").toPath();
            Files.write(tmp.resolve("file"), new byte[5]);
            try {
                Files.createSymbolicLink(tmp.resolve("link"), Paths.get("file"));
                Files.createSymbolicLink(tmp.resolve("dangling"), Paths.get("nowhere"));
            } catch (IOException | UnsupportedOperationException e) {
                assumeNoException(e); // Windows wants a privilege for it
            }
            Stat64 link = stat("_lstat", "/tmp/link"), file = stat("_lstat", "/tmp/file");
            assertEquals((short) (IO.S_IFLNK | 0755), link.st_mode);
            assertEquals(4, link.st_size);
            assertEquals(8, link.st_blocks);
            assertEquals(1, link.st_nlink);
            assertNotEquals(file.st_ino, link.st_ino);
            assertEquals(0, call("_chmod", "/tmp/link", 0600));
            assertEquals((short) (IO.S_IFLNK | 0755), stat("_lstat", "/tmp/link").st_mode);
            for (Stat64 stat : new Stat64[]{stat("_stat", "/tmp/link"), stat("_stat", "/tmp/file")}) {
                assertEquals((short) (IO.S_IFREG | 0600), stat.st_mode);
                assertEquals(file.st_ino, stat.st_ino);
                assertEquals(5, stat.st_size);
            }

            UnidbgPointer buffer = UnidbgPointer.pointer(emulator, function("_malloc", 0x100));
            buffer.write(0, "????????".getBytes(StandardCharsets.UTF_8), 0, 8);
            assertEquals(4, call("_readlink", "/tmp/link", buffer, 0x100));
            assertEquals("file????", new String(buffer.getByteArray(0, 8), StandardCharsets.UTF_8));
            assertEquals(3, call("_readlink", "/tmp/dangling", buffer, 3));
            failed(UnixEmulator.EINVAL, "_readlink", "/tmp/file", buffer, 0x100);
            assertEquals((short) (IO.S_IFLNK | 0755), stat("_lstat", "/tmp/dangling").st_mode);
            failed(UnixEmulator.ENOENT, "_stat", "/tmp/dangling", buffer);

            long dir = function("_opendir", "/tmp").longValue();
            Map<String, Long> links = new HashMap<>();
            UnidbgPointer pointer;
            while ((pointer = UnidbgPointer.pointer(emulator, function("_readdir", dir))) != null) {
                if (pointer.getByte(20) == Dirent.DT_LNK) {
                    links.put(pointer.getString(21), pointer.getLong(0));
                }
            }
            assertEquals(new HashSet<>(Arrays.asList("link", "dangling")), links.keySet());
            assertEquals((Long) link.st_ino, links.get("link"));
        });
    }

}
