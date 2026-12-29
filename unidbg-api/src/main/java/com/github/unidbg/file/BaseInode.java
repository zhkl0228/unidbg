package com.github.unidbg.file;

import com.github.unidbg.unix.IO;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.IntPredicate;

/**
 * What the guest knows of a file besides its content: the host does not have the mode and the owner that the guest gives
 * it. A file keeps them when it gets another name, and as long as it is open when it is deleted.
 */
public abstract class BaseInode {

    protected static final int BLOCK_SIZE = 0x1000;

    private static final int FILE_MODE = 0644;
    private static final int DIRECTORY_MODE = 0755;
    private static final int LINK_MODE = 0755; // of Darwin, as Linux does not have create set it

    private static final AtomicLong ANONYMOUS = new AtomicLong(20000);

    /**
     * @return a number for what has no name in the file system, like a pipe or a socket
     */
    public static long nextAnonymous() {
        return ANONYMOUS.incrementAndGet();
    }

    private final long number;

    /**
     * On the host, more than one when the guest made hard links. Empty when it is in memory only or deleted.
     */
    private final List<File> files = new ArrayList<>();
    private boolean deleted;
    private File newName; // on the host, null as long as it has the one that the guest first asked about

    /**
     * The guest made the file with the call that is under way.
     */
    private boolean created;

    /**
     * The permission bits, null as long as the guest did not set them.
     */
    private Integer mode;
    private int uid, gid;

    private FileTime accessTime; // null for that of the last modification
    private FileTime modifyTime; // what the guest set, or that of a file that is not on the host
    private FileTime hostModifyTime; // what the host made of modifyTime, which can be less precise
    private FileTime changeTime; // null for that of the last modification

    protected BaseInode(long number, File file) {
        this.number = number;
        if (file == null) {
            modifyTime = now();
        } else {
            files.add(file);
        }
    }

    private static FileTime now() {
        return FileTime.from(Instant.now());
    }

    public final long getNumber() {
        return number;
    }

    /**
     * @return one of its names on the host, null when it is in memory only or deleted
     */
    protected final File getFile() {
        return files.isEmpty() ? null : files.get(0);
    }

    protected final List<File> getFiles() {
        return files;
    }

    /**
     * @return how many names a file has, 0 when it is deleted
     */
    public final int getLinks() {
        return deleted ? 0 : Math.max(files.size(), 1);
    }

    /**
     * For a file that never had a name.
     */
    protected final void setDeleted() {
        deleted = true;
    }

    protected final boolean isDeleted() {
        return deleted;
    }

    /**
     * @return the last one on the host when it is deleted, null as long as it has the one that the guest first asked about
     */
    final File getNewName() {
        return newName;
    }

    /**
     * Reads what is kept with the file on the host, where another emulator may have changed it, also before the file goes.
     */
    protected void load() {
    }

    /**
     * Keeps with the file on the host what is to outlast the emulator.
     */
    protected void save() {
    }

    /**
     * @param mode null when the guest did not set it
     */
    protected final void restore(Integer mode, int uid, int gid) {
        this.mode = mode;
        this.uid = uid;
        this.gid = gid;
    }

    final void rename(File oldFile, File newFile) {
        files.set(files.indexOf(oldFile), newFile);
        newName = files.get(0);
    }

    final void addLink(File file) {
        load();
        files.add(file);
        updateChangeTime();
        save();
    }

    /**
     * Before the name goes on the host.
     */
    final void removeLink(File file) {
        load();
        if (files.size() == 1) {
            modifyTime = getModifyTime();
            deleted = true;
        }
        files.remove(file);
        if (!deleted) {
            newName = files.get(0);
        }
        updateChangeTime();
    }

    final void setCreated(int uid, int gid) {
        created = true;
        this.uid = uid;
        this.gid = gid;
    }

    final void updateChangeTime() {
        changeTime = now();
    }

    /**
     * The guest set something other than the content.
     */
    protected void setChanged() {
        updateChangeTime();
    }

    /**
     * Sets the permission bits when the guest just made the file.
     *
     * @return whether it did
     */
    public final boolean create(int mode) {
        boolean result = created;
        if (created) {
            created = false;
            this.mode = mode;
            int usual = isSymbolicLink() ? LINK_MODE : getFile().isDirectory() ? DIRECTORY_MODE : FILE_MODE;
            if (uid != 0 || gid != 0 || mode != usual) { // else it has it anyway
                save();
            }
        }
        return result;
    }

    /**
     * @param mode the permission bits, with S_ISUID, S_ISGID and S_ISVTX
     */
    public final void setMode(int mode) {
        load();
        this.mode = mode;
        setChanged();
        save();
    }

    /**
     * @return the permission bits, null as long as the guest did not set them
     */
    protected final Integer getMode() {
        return mode;
    }

    /**
     * @param type     S_IFREG, S_IFSOCK, S_IFIFO, S_IFDIR, S_IFLNK or S_IFCHR
     * @param linkMode the permission bits of a symbolic link that nothing changed
     * @return the type with the permission bits
     */
    protected final int getMode(int type, int linkMode) {
        switch (type) {
            case IO.S_IFLNK:
                return type | (mode == null ? linkMode : mode);
            case IO.S_IFREG:
            case IO.S_IFSOCK:
            case IO.S_IFIFO:
                return type | (mode == null ? FILE_MODE : mode);
            case IO.S_IFDIR:
                return type | (mode == null ? DIRECTORY_MODE : mode);
            case IO.S_IFCHR:
                return type | (mode == null ? 0666 : mode);
            default:
                throw new IllegalArgumentException("type=0x" + Integer.toHexString(type));
        }
    }

    /**
     * @return whether the guest took the permission to execute it from everybody, which holds for root as well. Of a file
     * that the guest did not make the mode on a device is not known.
     */
    public final boolean isNotExecutable() {
        load();
        return mode != null && (mode & 0111) == 0;
    }

    /**
     * @param uid    of a user other than root
     * @param groups tells whether the user is in a group
     * @param access the bits of R_OK, W_OK and X_OK
     * @return whether the permission bits that the guest has set keep the user from that
     */
    public final boolean isRefused(int uid, IntPredicate groups, int access) {
        load();
        if (mode == null) {
            return false;
        }
        int granted = uid == this.uid ? mode >> 6 : groups.test(gid) ? mode >> 3 : mode;
        return (granted & access) != access;
    }

    /**
     * @param uid -1 to keep it
     * @param gid -1 to keep it
     */
    public final void setOwner(int uid, int gid) {
        load();
        if (uid != -1) {
            this.uid = uid;
        }
        if (gid != -1) {
            this.gid = gid;
        }
        setChanged();
        save();
    }

    protected final int getUid() {
        return uid;
    }

    protected final int getGid() {
        return gid;
    }

    /**
     * @return for a symbolic link its own, as what it leads to has another inode, or does not exist
     */
    private FileTime getHostModifyTime() throws IOException {
        return Files.getLastModifiedTime(getFile().toPath(), LinkOption.NOFOLLOW_LINKS);
    }

    protected final boolean isSymbolicLink() {
        File file = getFile();
        return file != null && Files.isSymbolicLink(file.toPath());
    }

    public final FileTime getModifyTime() {
        if (files.isEmpty()) {
            return modifyTime;
        }
        try {
            FileTime time = getHostModifyTime();
            return time.equals(hostModifyTime) ? modifyTime : time;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public final FileTime getAccessTime() {
        return accessTime == null ? getModifyTime() : accessTime;
    }

    public final FileTime getChangeTime() {
        FileTime modifyTime = getModifyTime();
        return changeTime == null || changeTime.compareTo(modifyTime) < 0 ? modifyTime : changeTime;
    }

    /**
     * @param accessTime null to keep it
     * @param modifyTime null to keep it
     */
    public void setTimes(FileTime accessTime, FileTime modifyTime) {
        this.accessTime = accessTime == null ? getAccessTime() : accessTime;
        if (modifyTime != null) {
            this.modifyTime = modifyTime;
            File file = getFile();
            if (file != null) {
                try {
                    if (!isSymbolicLink()) { // Java sets the time of what it leads to
                        Files.setLastModifiedTime(file.toPath(), modifyTime);
                    }
                    hostModifyTime = getHostModifyTime();
                } catch (IOException e) {
                    throw new UncheckedIOException(e);
                }
            }
        }
        setChanged();
    }

    /**
     * @return how many blocks of 512 bytes a file of the size has
     */
    protected static long getBlocks(long size) {
        return (size + BLOCK_SIZE - 1) / BLOCK_SIZE * (BLOCK_SIZE / 512);
    }

    private int writableMappings;

    /**
     * @param change 1 for a shared mapping that writes to the file, -1 when it goes
     */
    public final void countWritableMapping(int change) {
        writableMappings += change;
    }

    public final boolean isMappedToWrite() {
        return writableMappings > 0;
    }

}
