package com.github.unidbg.file.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.BaseFileSystem;
import com.github.unidbg.file.FileSystem;
import com.github.unidbg.ios.file.DirectoryFileIO;
import com.github.unidbg.ios.file.SimpleFileIO;
import com.github.unidbg.ios.file.Stdin;
import com.github.unidbg.ios.file.Stdout;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import org.apache.commons.io.FileUtils;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

public class DarwinFileSystem extends BaseFileSystem<DarwinFileIO, DarwinInode> implements FileSystem<DarwinFileIO>, IOConstants {

    private static final int ENOTEMPTY = 66; // the number that Darwin has

    public DarwinFileSystem(Emulator<DarwinFileIO> emulator, File rootDir) {
        super(emulator, rootDir);
    }

    @Override
    protected void initialize(File rootDir) throws IOException {
        super.initialize(rootDir);

        FileUtils.forceMkdir(new File(rootDir, "private"));
    }

    @Override
    public DarwinFileIO createSimpleFileIO(File file, int oflags, String path) {
        return new SimpleFileIO(oflags, file, path);
    }

    @Override
    public DarwinFileIO createDirectoryFileIO(File file, int oflags, String path) {
        return new DirectoryFileIO(oflags, path, file);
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
    public int rmdir(String path) {
        int ret = super.rmdir(path);
        return ret == -UnixEmulator.ENOTEMPTY ? -ENOTEMPTY : ret;
    }

    @Override
    public int unlink(String path) {
        int ret = super.unlink(path);
        return ret == -UnixEmulator.EISDIR ? -UnixEmulator.EPERM : ret;
    }

    @Override
    protected DarwinInode createInode(long number, File file) {
        return new DarwinInode(number, file);
    }

    /**
     * lstat of a symbolic link.
     * @param target what {@link #readLink(String)} has for the path
     */
    public final void statLink(String path, String target, StatStructure stat) {
        getLinkInode(new File(rootDir, path)).stat(stat, path, IO.S_IFLNK, 1, target.getBytes(StandardCharsets.UTF_8).length);
    }

    @Override
    protected void onCreated(File file) {
        FileUtils.deleteQuietly(DarwinInode.getAttrFile(file)); // of one that the host deleted
        super.onCreated(file);
        postToDirectory(file, isDirectory(file));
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
    protected void onRenamed(File oldFile, File newFile, boolean replaced) {
        super.onRenamed(oldFile, newFile, replaced);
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
        if (!newFile.isFile()) {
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

    @Override
    public int rename(String oldPath, String newPath) {
        int ret = super.rename(oldPath, newPath);
        return ret == -UnixEmulator.ENOTEMPTY ? -ENOTEMPTY : ret;
    }
}
