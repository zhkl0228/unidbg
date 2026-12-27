package com.github.unidbg.ios.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.arm.ARM;
import com.github.unidbg.file.UnidbgFileFilter;
import com.github.unidbg.file.ios.BaseDarwinFileIO;
import com.github.unidbg.file.ios.DarwinFileSystem;
import com.github.unidbg.file.ios.DarwinInode;
import com.github.unidbg.file.ios.StatStructure;
import com.github.unidbg.ios.struct.Dirent;
import com.github.unidbg.unix.IO;
import com.sun.jna.Pointer;
import org.apache.commons.io.FilenameUtils;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.*;

public class DirectoryFileIO extends BaseDarwinFileIO {

    public static class DirectoryEntry {
        private final byte type;
        private final String name;
        private File file; // on the host
        public DirectoryEntry(boolean isFile, String name) {
            this(isFile ? Dirent.DT_REG : Dirent.DT_DIR, name);
        }
        private DirectoryEntry(byte type, String name) {
            this.type = type;
            this.name = name;
        }
    }

    private static DirectoryEntry[] createEntries(File dir) {
        List<DirectoryEntry> list = new ArrayList<>();
        File[] files = dir.listFiles(new UnidbgFileFilter());
        if (files != null) {
            Arrays.sort(files);
            for (File file : files) {
                byte type = Files.isSymbolicLink(file.toPath()) ? Dirent.DT_LNK : file.isFile() ? Dirent.DT_REG : Dirent.DT_DIR;
                DirectoryEntry entry = new DirectoryEntry(type, file.getName());
                entry.file = file;
                list.add(entry);
            }
        }
        return list.toArray(new DirectoryEntry[0]);
    }

    private final String path;

    private final DirectoryEntry[] given; // null for the files that a directory of the host has

    private List<DirectoryEntry> entries; // what there was when the guest began to read them

    private final File dir;

    private DarwinInode inode;
    private DarwinFileSystem fileSystem;

    @Override
    public void onOpen(Emulator<?> emulator) {
        pos = 0;
        inode = null;
        getInode(emulator);
    }

    @Override
    public DarwinInode getInode(Emulator<?> emulator) {
        if (inode == null) {
            fileSystem = (DarwinFileSystem) emulator.getFileSystem();
            inode = dir == null ? fileSystem.getInode(path) : fileSystem.getInode(dir, path);
        }
        return inode;
    }

    private String getEntryPath(DirectoryEntry entry) {
        return FilenameUtils.normalizeNoEndSeparator(path + "/" + entry.name, true);
    }

    /**
     * @return never 0, as readdir leaves such an entry out
     */
    private long getInodeNumber(DirectoryEntry entry) {
        if (entry.file == null) {
            return fileSystem.getInode(getEntryPath(entry)).getNumber();
        }
        return (entry.type == Dirent.DT_LNK ? fileSystem.getLinkInode(entry.file) : fileSystem.getInode(entry.file, getEntryPath(entry))).getNumber();
    }

    /**
     * The file of a socket or of a pipe is a regular one on the host. It may be gone since the directory was opened.
     */
    private byte getEntryType(DirectoryEntry entry) {
        boolean file = entry.type == Dirent.DT_REG && entry.file != null && entry.file.exists();
        return file ? fileSystem.getInode(entry.file, getEntryPath(entry)).getDirentType() : entry.type;
    }

    public DirectoryFileIO(int oflags, String path, File dir) {
        this(oflags, path, dir, (DirectoryEntry[]) null);
    }

    public DirectoryFileIO(int oflags, String path, DirectoryEntry... entries) {
        this(oflags, path, null, entries);
    }

    public DirectoryFileIO(int oflags, String path, File dir, DirectoryEntry... entries) {
        super(oflags);

        this.path = path;
        this.dir = dir;

        this.given = entries;
    }

    private List<DirectoryEntry> readEntries() {
        List<DirectoryEntry> list = new ArrayList<>();
        list.add(new DirectoryEntry(false, "."));
        list.add(new DirectoryEntry(false, ".."));
        if (dir != null) {
            list.get(0).file = dir;
            list.get(1).file = new File(dir, "..");
        }
        Collections.addAll(list, given == null ? createEntries(Objects.requireNonNull(dir)) : given);
        return list;
    }

    @Override
    protected vtype getType(Emulator<?> emulator) {
        return vtype.VDIR;
    }

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        int links = 0; // "." and ".." and the directories in it
        List<DirectoryEntry> entries = readEntries();
        for (DirectoryEntry entry : entries) {
            if (entry.type == Dirent.DT_DIR) {
                links++;
            }
        }
        getInode(emulator).stat(stat, path, IO.S_IFDIR, links, (long) entries.size() * DarwinInode.DIRECTORY_ENTRY_SIZE);
        return 0;
    }

    @Override
    public void close() {
    }

    @Override
    public String toString() {
        return path;
    }

    @Override
    public String getPath() {
        return path;
    }

    /**
     * The entry that is read next.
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
    public int getdirentries64(Pointer buf, int bufSize) {
        if (pos == 0 || entries == null) {
            entries = readEntries();
        }
        int offset = 0;
        for (; pos < entries.size(); pos++) {
            DirectoryEntry entry = entries.get(pos);
            byte[] data = entry.name.getBytes(StandardCharsets.UTF_8);
            long d_reclen = ARM.alignSize(data.length + 24, 8);

            if (offset + d_reclen >= bufSize) {
                break;
            }

            Dirent dirent = new Dirent(buf.share(offset));
            dirent.d_fileno = getInodeNumber(entry);
            dirent.d_reclen = (short) d_reclen;
            dirent.d_type = getEntryType(entry);
            dirent.d_namlen = (short) (data.length);
            dirent.d_name = Arrays.copyOf(data, data.length + 1);
            dirent.pack();
            offset = (int) (offset + d_reclen);
        }

        return offset;
    }

    private static final int FIRST_ENTRY = 2; // after "." and ".."

    /**
     * For the calls that read the attributes too, which leave out "." and "..", and do not count them.
     *
     * @return the path of the entry that is read next, null when there is none left
     */
    public String getNextPath() {
        if (pos == 0 || entries == null) {
            entries = readEntries();
        }
        return FIRST_ENTRY + pos < entries.size() ? FilenameUtils.normalizeNoEndSeparator(path + "/" + entries.get(FIRST_ENTRY + pos).name, true) : null;
    }

    public void skipEntry() {
        pos++;
    }

}
