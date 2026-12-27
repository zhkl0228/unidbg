package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.ios.DarwinFileIO;
import com.github.unidbg.ios.file.ByteArrayFileIO;
import com.github.unidbg.ios.file.DirectoryFileIO;
import com.github.unidbg.ios.file.DirectoryFileIO.DirectoryEntry;
import com.sun.jna.Platform;
import org.junit.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.junit.Assume.assumeFalse;

/**
 * What NSFileManager and NSURL tell of files, and the system calls that only they make. The functions are in
 * src/test/native/file_manager.m.
 */
public class FileManagerTest extends AbstractNativeTest {

    public FileManagerTest() {
        super("libfile_manager.dylib");
    }

    @Test
    public void files() throws IOException {
        check("file_manager_lists", "file_manager_replaces");
    }

    @Test
    public void links() throws IOException {
        assumeFalse("It takes a privilege to make a link there", Platform.isWindows());
        check("file_manager_links");
    }

    @Test
    public void values() throws IOException {
        check("url_values", "url_hidden", "url_volumes", "device_volume");
    }

    @Test
    public void protection() throws IOException {
        check("file_protection");
    }

    /** As those of an app are. */
    @Test
    public void filesOfResolver() throws IOException {
        files = this::resolve;
        check("given_files");
    }

    private FileResult<DarwinFileIO> resolve(Emulator<DarwinFileIO> emulator, String path, int oflags) {
        switch (path) {
            case "/given":
                return FileResult.success(new DirectoryFileIO(oflags, path, new DirectoryEntry(true, ".hidden"), new DirectoryEntry(false, "dir"), new DirectoryEntry(true, "file")));
            case "/given/dir":
                return FileResult.success(new DirectoryFileIO(oflags, path, new DirectoryEntry(true, "inner")));
            case "/given/.hidden":
            case "/given/dir/inner":
            case "/given/file":
                return FileResult.success(new ByteArrayFileIO(oflags, path, "content".getBytes(StandardCharsets.UTF_8)));
            default:
                return null;
        }
    }

    @Test
    public void systemCalls() throws IOException {
        check("file_access", "directory_attributes", "directory_bulk");
    }

    @Test
    public void systemCallsWithLinks() throws IOException {
        assumeFalse("It takes a privilege to make a link there", Platform.isWindows());
        check("file_numbers", "file_limits");
    }

}
