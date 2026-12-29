package com.github.unidbg.linux;

import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.linux.file.ByteArrayFileIO;
import org.junit.Test;

import java.io.IOException;

/**
 * Memory mappings and file descriptors. The functions are in src/test/native/android/files.c, the numbers are what they
 * return on Linux.
 */
public class FilesTest extends NativeLibraryTest {

    public FilesTest() {
        super("files");
    }

    @Test
    public void mapFileFixed() throws IOException {
        check(11111, "map_file_fixed");
    }

    @Test
    public void mapFileUnaligned() throws IOException {
        check(1022, "map_file_unaligned");
    }

    @Test
    public void mapFileHint() throws IOException {
        check(11, "map_file_hint");
    }

    @Test
    public void unmapParts() throws IOException {
        check(11111, "unmap_parts");
    }

    @Test
    public void unmapProtected() throws IOException {
        check(111, "unmap_protected");
    }

    @Test
    public void reserveAddresses() throws IOException {
        check(1111111, "reserve_addresses");
    }

    @Test
    public void mapTooMuch() throws IOException {
        check(111, "map_too_much");
    }

    @Test
    public void dupFile() throws IOException {
        check(11111, "dup_file");
    }

    @Test
    public void dupPipe() throws IOException {
        check(111, "dup_pipe");
    }

    @Test
    public void truncateFile() throws IOException {
        check(1111, "truncate_file");
    }

    @Test
    public void getLock() throws IOException {
        check(11, "get_lock");
    }

    @Test
    public void netlinkRaw() throws IOException {
        check(1, "netlink_raw");
    }

    @Test
    public void cpuTime() throws IOException {
        check(11, "cpu_time");
    }

    @Test
    public void seekFile() throws IOException {
        check(111111, "seek_file");
    }

    @Test
    public void writeMemory() throws IOException {
        check(111111, "write_memory");
    }

    @Test
    public void readOnlyMemory() throws IOException {
        check(111, "read_only_memory");
    }

    @Test
    public void onlyFile() throws IOException {
        check(111111, "only_file");
    }

    @Test
    public void emptyPath() throws IOException {
        check(11, "empty_path");
    }

    @Test
    public void readDirectory() throws IOException {
        check(1111, "read_directory");
    }

    @Test
    public void readAt() throws IOException {
        check(111111, "read_at");
    }

    @Test
    public void seekNowhere() throws IOException {
        check(111111, "seek_nowhere");
    }

    @Test
    public void fileSystem() throws IOException {
        check(1111, "file_system");
    }

    @Test
    public void renameFile() throws IOException {
        check(111111, "rename_file");
    }

    @Test
    public void shareFile() throws IOException {
        check(11111111, "share_file");
    }

    @Test
    public void shareBetweenMappings() throws IOException {
        check(11111111, "share_between_mappings");
    }

    @Test
    public void mapNoFile() throws IOException {
        check(1111111, "map_no_file");
    }

    @Test
    public void moveSharedFile() throws IOException {
        check(111, "move_shared_file");
    }

    @Test
    public void unlinkSharedFile() throws IOException {
        check(111111, "unlink_shared_file");
    }

    @Test
    public void renameOpenFile() throws IOException {
        check(1111111, "rename_open_file");
    }

    @Test
    public void deleteOpenFile() throws IOException {
        check(111111, "delete_open_file");
    }

    @Test
    public void changeUmask() throws IOException {
        check(11, "change_umask");
    }

    @Test
    public void mapFileOffset() throws IOException {
        check64(11, "map_file_offset");
    }

    @Test
    public void randomNumbers() throws IOException {
        check(11, "random_numbers");
    }

    @Test
    public void bytesToRead() throws IOException {
        check(11111, "bytes_to_read");
    }

    @Test
    public void unknownRequests() throws IOException {
        check(111111, "unknown_requests");
    }

    @Test
    public void queryMapping() throws IOException {
        check(1, "query_mapping");
    }

    @Override
    protected FileResult<AndroidFileIO> resolve(String path, int oflags) {
        return "/data/local/tmp/memory".equals(path) ? FileResult.success(new ByteArrayFileIO(oflags, path, "bytes".getBytes())) : null;
    }
}
