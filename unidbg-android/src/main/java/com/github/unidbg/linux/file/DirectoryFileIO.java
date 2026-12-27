package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.UnidbgFileFilter;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.file.linux.LinuxFileSystem;
import com.github.unidbg.file.linux.StatStructure;
import com.github.unidbg.linux.struct.Dirent;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

public class DirectoryFileIO extends BaseAndroidFileIO {

    public enum DirentType {
        DT_FIFO(1), /* FIFO */
        DT_CHR(2), /* character device */
        DT_DIR(4), /* directory */
        DT_BLK(6), /* block device */
        DT_REG(8), /* regular file */
        DT_LNK(10), /* symbolic link */
        DT_SOCK(12), /* socket */
        DT_WHT(14); /* whiteout */
        private final byte type;
        DirentType(int type) {
            this.type = (byte) type;
        }
    }

    public static class DirectoryEntry {
        private final DirentType type;
        private final String name;
        private File file; // on the host
        public DirectoryEntry(boolean isFile, String name) {
            this(isFile ? DirentType.DT_REG : DirentType.DT_DIR, name);
        }
        public DirectoryEntry(DirentType type, String name) {
            this.type = type;
            this.name = name;
        }
    }

    private DirectoryEntry[] createEntries() {
        List<DirectoryEntry> list = new ArrayList<>();
        File[] files = dir.listFiles(new UnidbgFileFilter());
        if (files != null) {
            Arrays.sort(files);
            for (File file : files) {
                DirectoryEntry entry = new DirectoryEntry(getType(file), file.getName());
                entry.file = file;
                list.add(entry);
            }
        }
        return list.toArray(new DirectoryEntry[0]);
    }

    private DirentType getType(File file) {
        if (Files.isSymbolicLink(file.toPath())) {
            return DirentType.DT_LNK;
        }
        if (!file.isFile()) {
            return DirentType.DT_DIR;
        }
        return fileSystem == null ? DirentType.DT_REG : getInode(file).getDirentType();
    }

    private final String path;

    private final DirectoryEntry[] given; // null for the files that a directory of the host has

    private List<DirectoryEntry> entries; // what there was when the guest began to read them

    /**
     * On the host, null when only the names are known.
     */
    private final File dir;
    private Inode inode;
    private LinuxFileSystem fileSystem;

    private long getInodeNumber(DirectoryEntry entry) {
        if (entry.file == null || fileSystem == null) {
            return 0;
        }
        return (entry.type == DirentType.DT_LNK ? fileSystem.getLinkInode(entry.file) : getInode(entry.file)).getNumber();
    }

    /**
     * @param file in the directory
     */
    private Inode getInode(File file) {
        return fileSystem.getInode(file, path + "/" + file.getName());
    }

    public DirectoryFileIO(int oflags, String path, File dir) {
        this(oflags, path, dir, null);
    }

    public DirectoryFileIO(int oflags, String path, DirectoryEntry... entries) {
        this(oflags, path, null, entries);
    }

    private DirectoryFileIO(int oflags, String path, File dir, DirectoryEntry[] given) {
        super(oflags);

        this.path = path;
        this.dir = dir;
        this.given = given;
    }

    /**
     * @return what is in it now, without "." and ".."
     */
    public List<String> getNames() {
        return Arrays.stream(given == null ? createEntries() : given).map(entry -> entry.name).collect(Collectors.toList());
    }

    private List<DirectoryEntry> readEntries() {
        List<DirectoryEntry> list = new ArrayList<>();
        list.add(new DirectoryEntry(false, "."));
        list.add(new DirectoryEntry(false, ".."));
        if (dir != null) {
            list.get(0).file = dir;
            list.get(1).file = new File(dir, "..");
        }
        Collections.addAll(list, given == null ? createEntries() : given);
        return list;
    }

    @Override
    public void onOpen(Emulator<?> emulator) {
        pos = 0;
        inode = null;
        getInode(emulator);
    }

    @Override
    public Inode getInode(Emulator<?> emulator) {
        if (inode == null) {
            fileSystem = (LinuxFileSystem) emulator.getFileSystem();
            inode = dir == null ? fileSystem.getInode(path) : fileSystem.getInode(dir, path);
        }
        return inode;
    }

    /**
     * The entry that is read next, what d_off of the one before tells.
     */
    private int pos;

    @Override
    public long lseek(long offset, int whence) {
        switch (whence) {
            case SEEK_SET:
                pos = (int) offset;
                return pos;
            case SEEK_CUR:
                pos += (int) offset;
                return pos;
            default:
                return super.lseek(offset, whence);
        }
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        return -UnixEmulator.EISDIR;
    }

    @Override
    public int fallocate(int mode, long offset, long length) {
        return -UnixEmulator.EBADF; // it is open for reading only
    }

    @Override
    public int getdents64(Pointer dirp, int size) {
        if (pos == 0 || entries == null) {
            entries = readEntries();
        }
        int offset = 0;
        for (; pos < entries.size(); pos++) {
            DirectoryEntry entry = entries.get(pos);
            byte[] data = entry.name.getBytes(StandardCharsets.UTF_8);
            long d_reclen = ARM.alignSize(data.length + 24, 8);

            if (offset + d_reclen >= size) {
                break;
            }

            Dirent dirent = new Dirent(dirp.share(offset));
            dirent.d_ino = getInodeNumber(entry);
            dirent.d_off = pos + 1;
            dirent.d_reclen = (short) d_reclen;
            dirent.d_type = entry.type.type;
            dirent.d_name = Arrays.copyOf(data, data.length + 1);
            dirent.pack();
            offset += d_reclen;
        }

        return offset;
    }

    @Override
    public void close() {
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        int links = 0; // "." and ".." of each directory in it
        for (DirectoryEntry entry : readEntries()) {
            if (entry.type == DirentType.DT_DIR) {
                links++;
            }
        }
        getInode(emulator).stat(stat, IO.S_IFDIR, links, dir == null ? 0 : 0x1000);
        return 0;
    }

    @Override
    public String toString() {
        return path;
    }

    @Override
    public String getPath() {
        return path;
    }
}
