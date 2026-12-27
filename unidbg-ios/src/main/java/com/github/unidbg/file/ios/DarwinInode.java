package com.github.unidbg.file.ios;

import com.alibaba.fastjson.JSON;
import com.github.unidbg.file.BaseInode;
import com.github.unidbg.file.UnidbgFileFilter;
import com.github.unidbg.ios.file.LocalSocket;
import com.github.unidbg.ios.file.PipeBuffer;
import com.github.unidbg.ios.struct.Dirent;
import com.github.unidbg.unix.IO;
import org.apache.commons.io.FileUtils;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeSet;

/**
 * As HFS+ has it, which is what statfs tells of. The mode, the owner, the flags and the extended attributes that the guest
 * gives a file on the host outlast the emulator: they are in a file next to it, or in the directory.
 */
public final class DarwinInode extends BaseInode {

    /**
     * What the size of a directory counts for each entry.
     */
    public static final int DIRECTORY_ENTRY_SIZE = 34;

    public static final int NOTE_DELETE = 0x00000001; /* vnode was removed */
    public static final int NOTE_WRITE = 0x00000002; /* data contents changed */
    public static final int NOTE_EXTEND = 0x00000004; /* size increased */
    public static final int NOTE_ATTRIB = 0x00000008; /* attributes changed */
    public static final int NOTE_LINK = 0x00000010; /* link count changed */
    public static final int NOTE_RENAME = 0x00000020; /* vnode was renamed */
    public static final int NOTE_NONE = 0x00000080; /* No specific vnode event: to test for EVFILT_READ activation*/
    private static final int NOTE_COUNT = 8;

    public static final String FINDER_INFO = "com.apple.FinderInfo"; // the extended attribute, which getattrlist has too
    public static final int FINDER_INFO_SIZE = 32;

    private static final int UF_HIDDEN = 0x8000;

    private int flags;
    private Integer protectionClass; // null as long as the guest did not say
    private Map<String, byte[]> xattr = new HashMap<>();
    private FileTime birthTime; // null as long as nobody asked for it
    private int type; // S_IFSOCK or S_IFIFO, 0 for any other file
    private LocalSocket socket; // null once it is closed

    private long eventCount;
    private final long[] lastEvents = new long[NOTE_COUNT]; // by the bit of the note: the number of the last one

    DarwinInode(long number, File file) {
        super(number, file);
    }

    /**
     * @return how much a file of the size takes on the disk
     */
    static long getAllocatedSize(long size) {
        return getBlocks(size) * 512;
    }

    /**
     * @return where the attributes of a file on the host are, which may be gone already
     */
    static File getAttrFile(File file) {
        if (isDirectory(file)) {
            return new File(file, UnidbgFileFilter.UNIDBG_PREFIX + ".json");
        }
        return new File(file.getParentFile(), UnidbgFileFilter.UNIDBG_PREFIX + "_" + file.getName() + ".json");
    }

    private static boolean isDirectory(File file) {
        return Files.isDirectory(file.toPath(), LinkOption.NOFOLLOW_LINKS);
    }

    @Override
    protected void load() {
        birthTime = getBirthTime();
        File file = getFile();
        File attrFile = file == null ? null : getAttrFile(file);
        if (attrFile == null || !attrFile.exists()) {
            return;
        }
        try {
            DarwinFileAttr attr = JSON.parseObject(FileUtils.readFileToString(attrFile, StandardCharsets.UTF_8), DarwinFileAttr.class);
            restore(attr.mode == 0 ? null : (Integer) (attr.mode & 07777), attr.uid, attr.gid);
            int type = attr.mode & ~07777;
            this.type = type == IO.S_IFSOCK || type == IO.S_IFIFO ? type : 0;
            flags = attr.flags;
            protectionClass = attr.protectionClass;
            xattr = attr.xattr == null ? new HashMap<>() : attr.xattr;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Override
    protected void save() {
        if (getFiles().isEmpty()) {
            return;
        }
        Integer mode = getMode();
        DarwinFileAttr attr = new DarwinFileAttr();
        int type = isDirectory(getFile()) ? IO.S_IFDIR : isSymbolicLink() ? IO.S_IFLNK : this.type == 0 ? IO.S_IFREG : this.type;
        attr.mode = mode == null ? 0 : mode | type; // so that it is not 0 without permissions
        attr.uid = getUid();
        attr.gid = getGid();
        attr.flags = flags;
        attr.protectionClass = protectionClass;
        attr.xattr = xattr;
        try {
            for (File file : getFiles()) {
                FileUtils.writeStringToFile(getAttrFile(file), JSON.toJSONString(attr), StandardCharsets.UTF_8);
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * Something happens to the file that the kqueues which watch it are to know. They ask for it.
     *
     * @param notes one or more of NOTE_DELETE and the others
     */
    public void post(int notes) {
        eventCount++;
        for (int i = 0; i < NOTE_COUNT; i++) {
            if ((notes & (1 << i)) != 0) {
                lastEvents[i] = eventCount;
            }
        }
    }

    /**
     * @return another number each time the content has changed
     */
    public int getWriteState() {
        return (int) lastEvents[Integer.numberOfTrailingZeros(NOTE_WRITE)];
    }

    /**
     * @return how often something has happened so far
     */
    public long getEventCount() {
        return eventCount;
    }

    /**
     * @param eventCount what {@link #getEventCount()} was
     * @return the notes of what has happened since then
     */
    public int getNotesSince(long eventCount) {
        int notes = 0;
        for (int i = 0; i < NOTE_COUNT; i++) {
            if (lastEvents[i] > eventCount) {
                notes |= 1 << i;
            }
        }
        return notes;
    }

    @Override
    protected void setChanged() {
        super.setChanged();
        post(NOTE_ATTRIB);
    }

    int getGroup() {
        load();
        return getGid();
    }

    public void setFlags(int flags) {
        load();
        this.flags = flags;
        setChanged();
        save();
    }

    /**
     * @param path of the file
     */
    public int getProtectionClass(String path) {
        load();
        return protectionClass == null ? DarwinVolume.getProtectionClass(path, getFile() != null && isDirectory(getFile())) : protectionClass;
    }

    /**
     * When the file is locked, one of the PROTECTION_CLASS constants.
     */
    public void setProtectionClass(int protectionClass) {
        load();
        this.protectionClass = protectionClass;
        save();
    }

    /**
     * Gives the file that was just made to a socket, for others to find it by.
     *
     * @param mode the permission bits
     */
    public void makeSocket(LocalSocket socket, int mode) {
        this.socket = socket;
        setType(IO.S_IFSOCK, mode);
    }

    private void setType(int type, int mode) {
        setMode(mode); // which reads what is kept with the file
        this.type = type;
        save();
    }

    /**
     * @return also when the socket is closed
     */
    public boolean isSocket() {
        load();
        return type == IO.S_IFSOCK;
    }

    /**
     * @return null when it is closed
     */
    public LocalSocket getSocket() {
        return socket;
    }

    public void onSocketClosed() {
        socket = null;
    }

    private PipeBuffer pipe;

    /**
     * Makes a pipe with a name of the file that was just made.
     *
     * @param mode the permission bits
     */
    public void makePipe(int mode) {
        setType(IO.S_IFIFO, mode);
    }

    /**
     * @return null for any other file
     */
    public PipeBuffer getPipe() {
        load();
        if (type == IO.S_IFIFO && pipe == null) {
            pipe = PipeBuffer.createNamed();
        }
        return pipe;
    }

    /**
     * @return that of a regular file on the host
     */
    public byte getDirentType() {
        load();
        return type == IO.S_IFSOCK ? Dirent.DT_SOCK : type == IO.S_IFIFO ? Dirent.DT_FIFO : Dirent.DT_REG;
    }

    /**
     * @return the names in the order that HFS+ has them in
     */
    public Collection<String> getXattrNames() {
        load();
        return new TreeSet<>(xattr.keySet());
    }

    /**
     * @return null when the file does not have the attribute
     */
    public byte[] getXattr(String name) {
        load();
        return xattr.get(name);
    }

    /**
     * @param data null to remove it
     */
    public void setXattr(String name, byte[] data) {
        load();
        if (data == null) {
            xattr.remove(name);
        } else if (FINDER_INFO.equals(name)) {
            setFinderInfo(data);
        } else {
            xattr.put(name, data);
        }
        setChanged();
        save();
    }

    /**
     * Zeros are the same as none. A change of the bit for an invisible file changes the flag for a hidden one too, but not the
     * other way round.
     */
    private void setFinderInfo(byte[] info) {
        byte[] none = new byte[FINDER_INFO_SIZE];
        byte[] old = Arrays.equals(info, none) ? xattr.remove(FINDER_INFO) : xattr.put(FINDER_INFO, info);
        boolean invisible = isInvisible(info);
        if (invisible != isInvisible(old == null ? none : old)) {
            flags = invisible ? flags | UF_HIDDEN : flags & ~UF_HIDDEN;
        }
    }

    private static boolean isInvisible(byte[] finderInfo) {
        return (finderInfo[8] & 0x40) != 0; // kIsInvisible of the flags, which are big-endian
    }

    /**
     * Never later than the last modification: setting that to an earlier time takes it along. A host that does not know it
     * has the time of the modification.
     */
    public FileTime getBirthTime() {
        FileTime modifyTime = getModifyTime();
        if (birthTime == null) {
            birthTime = getFile() == null ? modifyTime : getHostBirthTime();
        }
        if (modifyTime.compareTo(birthTime) < 0) {
            birthTime = modifyTime;
        }
        return birthTime;
    }

    private FileTime getHostBirthTime() {
        try {
            return Files.readAttributes(getFile().toPath(), BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS).creationTime();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public void setBirthTime(FileTime birthTime) {
        this.birthTime = birthTime;
        setChanged();
    }

    @Override
    public void setTimes(FileTime accessTime, FileTime modifyTime) {
        birthTime = getBirthTime(); // the host may take its own along, also to a later time
        super.setTimes(accessTime, modifyTime);
        birthTime = getBirthTime();
    }

    /**
     * @param hostType S_IFREG, S_IFDIR, S_IFLNK or S_IFCHR
     */
    public void stat(StatStructure stat, String path, int hostType, int links, long size) {
        load();
        int type = this.type == 0 ? hostType : this.type;
        stat.st_dev = DarwinVolume.of(path).getDevice();
        stat.st_ino = getNumber();
        stat.st_mode = (short) getMode(type, 0755);
        stat.st_nlink = (short) (isDeleted() && type != IO.S_IFDIR ? 0 : links);
        stat.st_uid = getUid();
        stat.st_gid = getGid();
        stat.st_rdev = 0;
        stat.setSize(size);
        stat.setBlockCount(type == IO.S_IFDIR ? 0 : getBlocks(size));
        stat.st_blksize = BLOCK_SIZE;
        stat.st_flags = flags;
        stat.st_gen = 0;

        Instant accessTime = getAccessTime().toInstant(), modifyTime = getModifyTime().toInstant();
        Instant changeTime = getChangeTime().toInstant(), birthTime = getBirthTime().toInstant();
        stat.setSt_atimespec(accessTime.getEpochSecond(), accessTime.getNano());
        stat.setSt_mtimespec(modifyTime.getEpochSecond(), modifyTime.getNano());
        stat.setSt_ctimespec(changeTime.getEpochSecond(), changeTime.getNano());
        stat.setSt_birthtimespec(birthTime.getEpochSecond(), birthTime.getNano());
        stat.pack();
    }

}
