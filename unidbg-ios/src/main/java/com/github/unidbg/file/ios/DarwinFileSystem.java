package com.github.unidbg.file.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.BaseFileSystem;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.FileSystem;
import com.github.unidbg.ios.file.ByteArrayFileIO;
import com.github.unidbg.ios.file.DirectoryFileIO;
import com.github.unidbg.ios.file.FifoFileIO;
import com.github.unidbg.ios.file.LinkFileIO;
import com.github.unidbg.ios.file.SimpleFileIO;
import com.github.unidbg.ios.file.Stdin;
import com.github.unidbg.ios.file.Stdout;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import org.apache.commons.io.FileUtils;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;

public class DarwinFileSystem extends BaseFileSystem<DarwinFileIO, DarwinInode> implements FileSystem<DarwinFileIO>, IOConstants {

    /** Of root, whom the process runs as. Without it CFPreferences does not even read the settings that all programs share. */
    public static final String HOME_DIR = "/var/root";

    public DarwinFileSystem(Emulator<DarwinFileIO> emulator, File rootDir) {
        super(emulator, rootDir);
    }

    @Override
    protected void initialize(File rootDir) throws IOException {
        super.initialize(rootDir);

        for (DarwinVolume volume : DarwinVolume.values()) {
            FileUtils.forceMkdir(new File(rootDir, volume.getMountPoint()));
        }
        FileUtils.forceMkdir(new File(rootDir, HOME_DIR));
    }

    public static boolean isIn(String path, String directory) {
        return path.equals(directory) || path.startsWith(directory + "/");
    }

    /**
     * On a device /var, /etc and /tmp are links to /private/var, /private/etc and /private/var/tmp. Here they are directories,
     * as a root directory may have files under both names, and what one of them does not have is looked for in the other.
     */
    @Override
    protected String getOtherName(String path) {
        if (isIn(path, "/private/var") || isIn(path, "/private/etc")) {
            return path.substring("/private".length());
        }
        String[] names = {};
        if (isIn(path, "/tmp")) {
            names = new String[]{"/var" + path, "/private/var" + path};
        } else if (isIn(path, "/var/tmp")) {
            names = new String[]{path.substring("/var".length()), "/private" + path};
        } else if (isIn(path, "/var") || isIn(path, "/etc")) {
            names = new String[]{"/private" + path};
        }
        for (String name : names) {
            if (Files.exists(new File(rootDir, name).toPath(), LinkOption.NOFOLLOW_LINKS)) {
                return name;
            }
        }
        return null;
    }

    @Override
    public DarwinFileIO createSimpleFileIO(File file, int oflags, String path) {
        DarwinInode inode = getInode(file);
        return inode.getPipe() == null ? new SimpleFileIO(oflags, file, path) : new FifoFileIO(oflags, inode, path);
    }

    @Override
    public DarwinFileIO createDirectoryFileIO(File file, int oflags, String path) {
        return new DirectoryFileIO(oflags, path, file);
    }

    @Override
    public DarwinFileIO createByteArrayFileIO(byte[] data, int oflags, String path) {
        return new ByteArrayFileIO(oflags, path, data);
    }

    @Override
    protected DarwinFileIO createStdin(int oflags) {
        return new Stdin(oflags);
    }

    @Override
    protected DarwinFileIO createStdout(int oflags, File stdio, String pathname) {
        return new Stdout(oflags, stdio, pathname, IO.STDERR.equals(pathname), null);
    }

    @Override
    protected boolean hasCreat(int oflags) {
        return (oflags & O_CREAT) != 0;
    }

    @Override
    protected boolean hasDirectory(int oflags) {
        return (oflags & O_DIRECTORY) != 0;
    }

    @Override
    protected boolean hasAppend(int oflags) {
        return (oflags & O_APPEND) != 0;
    }

    @Override
    protected boolean hasExcl(int oflags) {
        return (oflags & O_EXCL) != 0;
    }

    @Override
    public int unlink(String path) {
        int ret = super.unlink(path);
        return ret == -UnixEmulator.EISDIR ? -UnixEmulator.EPERM : ret;
    }

    /**
     * The number of the root directory of a volume.
     */
    private static final int ROOT_INODE = 2;

    @Override
    protected DarwinInode createInode(long number, File file, String path) {
        for (DarwinVolume volume : DarwinVolume.values()) {
            if (file != null && isAt(file, volume.getMountPoint())) {
                return new DarwinInode(ROOT_INODE, file);
            }
        }
        return new DarwinInode(number, file);
    }

    /**
     * @param number as the guest knows it
     * @return null when it knows no such file
     */
    public String getPath(DarwinVolume volume, long number) {
        return number == ROOT_INODE ? volume.getMountPoint() : findPath(number);
    }

    /**
     * @param path of a file
     * @return the number of the directory that it is in
     */
    long getParentNumber(String path) {
        if (DarwinVolume.isMountPoint(path)) {
            return ROOT_INODE - 1; // of nothing
        }
        String parent = normalize(path + "/..");
        return (exists(parent) ? open(parent, O_RDONLY).io.getInode(emulator) : getInode(parent)).getNumber();
    }

    @Override
    protected boolean isFollowing(int oflags) {
        return (oflags & (O_NOFOLLOW | O_SYMLINK)) == 0;
    }

    @Override
    protected boolean opensDirectoryWithCreat() {
        return true;
    }

    @Override
    protected DarwinFileIO createLinkFileIO(File file, String path, String target) {
        return new LinkFileIO(file, path, target);
    }

    @Override
    protected FileResult<DarwinFileIO> openLink(File file, int oflags, String path) {
        return (oflags & (O_SYMLINK | O_NOFOLLOW | O_DIRECTORY)) == O_SYMLINK ? FileResult.success(getLink(path)) : super.openLink(file, oflags, path);
    }

    @Override
    protected void onCreated(File file) {
        FileUtils.deleteQuietly(DarwinInode.getAttrFile(file)); // of one that the host deleted
        super.onCreated(file);
        protect(file);
        postToDirectory(file, isDirectory(file));
    }

    /**
     * A new file has the protection class of the directory, or the usual one when that has none.
     */
    private void protect(File file) {
        String path = getGuestPath(file);
        if (DarwinVolume.of(path) != DarwinVolume.DATA) {
            return;
        }
        File directory = file.getParentFile();
        int inherited = getInode(directory).getProtectionClass(getGuestPath(directory));
        int protectionClass = inherited == 0 && !isDirectory(file) ? DarwinFileIO.PROTECTION_CLASS_D : inherited;
        DarwinInode inode = getLinkInode(file);
        if (protectionClass != inode.getProtectionClass(path)) {
            inode.setProtectionClass(protectionClass);
        }
    }

    @Override
    protected void onLinked(File file, File link) {
        FileUtils.deleteQuietly(DarwinInode.getAttrFile(link)); // of one that the host deleted
        super.onLinked(file, link);
        getInode(file).post(DarwinInode.NOTE_LINK);
        postToDirectory(link, false);
    }

    /**
     * Tells of a change to the directory that the file is in.
     *
     * @param links whether it has another number of directories now, each of which counts as a link
     */
    private void postToDirectory(File file, boolean links) {
        DarwinInode inode = findInode(getKey(file).getParentFile());
        if (inode != null) {
            inode.post(links ? DarwinInode.NOTE_WRITE | DarwinInode.NOTE_LINK : DarwinInode.NOTE_WRITE);
        }
    }

    /**
     * That of the directory.
     */
    @Override
    protected int getNewGroup(File file) {
        return getInode(file.getParentFile()).getGroup();
    }

    @Override
    protected DarwinInode beforeDelete(File file) {
        DarwinInode inode = super.beforeDelete(file);
        FileUtils.deleteQuietly(DarwinInode.getAttrFile(file));
        if (inode != null) {
            inode.post(DarwinInode.NOTE_DELETE);
        }
        return inode;
    }

    @Override
    protected void onDeleted(File file, DarwinInode inode, boolean directory) {
        if (inode != null) {
            inode.post(DarwinInode.NOTE_LINK); // unlike when another file gets the name
        }
        postToDirectory(file, directory);
    }

    @Override
    protected void onRenamed(File oldFile, File newFile, boolean replaced, DarwinInode target) {
        super.onRenamed(oldFile, newFile, replaced, target);
        File newKey = getKey(newFile);
        boolean moved = !newKey.getParentFile().equals(getKey(oldFile).getParentFile());
        boolean links = isDirectory(newFile) && moved != replaced;
        postToDirectory(newFile, links);
        if (moved) {
            postToDirectory(oldFile, links);
        }
        DarwinInode inode = findInode(newKey);
        if (inode != null) {
            inode.post(DarwinInode.NOTE_RENAME);
        }
        if (isDirectory(newFile)) {
            return; // that of a directory is in it
        }
        File attrFile = DarwinInode.getAttrFile(oldFile), newAttrFile = DarwinInode.getAttrFile(newFile);
        FileUtils.deleteQuietly(newAttrFile); // of one that the host deleted
        if (attrFile.exists()) {
            try {
                Files.move(attrFile.toPath(), newAttrFile.toPath());
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
    }
}
