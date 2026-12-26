package com.github.unidbg.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import org.apache.commons.io.FileUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.StandardCopyOption;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.Objects;

public abstract class BaseFileSystem<T extends NewFileIO, I extends BaseInode> implements FileSystem<T> {

    /**
     * The mask of O_RDONLY, which is 0, O_WRONLY and O_RDWR, the same on Linux and Darwin.
     */
    private static final int O_ACCMODE = 3;

    private static final Logger log = LoggerFactory.getLogger(BaseFileSystem.class);

    protected final Emulator<T> emulator;
    protected final File rootDir;

    public BaseFileSystem(Emulator<T> emulator, File rootDir) {
        this.emulator = emulator;
        this.rootDir = rootDir;

        try {
            initialize(this.rootDir);
        } catch (IOException e) {
            throw new IllegalStateException("initialize file system failed", e);
        }
    }

    protected void initialize(File rootDir) throws IOException {
        FileUtils.forceMkdir(new File(rootDir, "tmp"));
    }

    /**
     * Of the files and directories on the host that the guest has asked about, also outside of the root directory.
     */
    private final Map<File, I> hostInodes = new HashMap<>();
    /**
     * Of those that are in memory only, by the path of the guest.
     */
    private final Map<String, I> memoryInodes = new HashMap<>();
    private long lastInode = 20; // more than those that the file system has for itself

    /**
     * @param file on the host, null for one that is in memory only
     */
    protected abstract I createInode(long number, File file);

    /**
     * For a file that exists not the canonical path, which Java 8 remembers for a while: a link may lead elsewhere by now.
     */
    private static File getRealFile(File file) throws IOException {
        return file.exists() ? file.toPath().toRealPath().toFile() : file.getCanonicalFile();
    }

    /**
     * @param file on the host. A link gives what it leads to.
     */
    public final I getInode(File file) {
        try {
            return hostInodes.computeIfAbsent(getRealFile(file), key -> createInode(++lastInode, key));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * @param path of the guest, for a file or a directory that is not on the host
     */
    public final I getInode(String path) {
        return memoryInodes.computeIfAbsent(path, key -> createInode(++lastInode, null));
    }

    /**
     * @return the name itself also when it is a link, in its directory without links
     */
    protected static File getKey(File file) {
        try {
            return new File(getRealFile(file.getParentFile()), file.getName());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * @param file on the host. A link gives its own, not that of what it leads to.
     */
    public final I getLinkInode(File file) {
        return hostInodes.computeIfAbsent(getKey(file), key -> createInode(++lastInode, key));
    }

    /**
     * @param key see {@link #getKey(File)}
     * @return null when the guest has not asked about it
     */
    protected final I findInode(File key) {
        return hostInodes.get(key);
    }

    /**
     * @return what a symbolic link has, which only the host makes, or null when the path is none
     */
    public final String readLink(String path) {
        File file = resolveFileInRootDir(path);
        if (file == null || !Files.isSymbolicLink(file.toPath())) {
            return null;
        }
        try {
            return Files.readSymbolicLink(file.toPath()).toString().replace(File.separatorChar, '/');
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * Resolves the given guest pathname against rootDir and returns the resulting
     * host {@link File} only when it is strictly contained within rootDir.
     * Path traversal components (e.g. {@code ../}) are neutralised by
     * canonicalization before the containment check is performed.
     *
     * @param pathname guest-controlled path component
     * @return the resolved host {@code File}, or {@code null} when the resolved
     *         path would escape rootDir (traversal attempt)
     */
    protected File resolveFileInRootDir(String pathname) {
        try {
            File candidate = new File(rootDir, pathname);
            String canonicalRoot = rootDir.getCanonicalPath();
            File parent = candidate.getParentFile();
            // Windows may refuse the name of a path below a file, for which the caller has an errno
            String canonicalCandidate = (parent.isFile() ? parent : candidate).getCanonicalPath();
            // Ensure the separator is appended so that a directory whose name is a
            // prefix of another directory is not mistakenly accepted.
            if (!canonicalRoot.endsWith(File.separator)) {
                canonicalRoot = canonicalRoot + File.separator;
            }
            if (canonicalCandidate.equals(canonicalRoot.substring(0, canonicalRoot.length() - 1))
                    || canonicalCandidate.startsWith(canonicalRoot)) {
                return candidate;
            }
            if (log.isDebugEnabled()) {
                log.debug("Path traversal rejected: pathname={}, candidate={}", pathname, canonicalCandidate);
            }
            return null;
        } catch (IOException e) {
            if (log.isDebugEnabled()) {
                log.debug("Failed to canonicalize path: pathname={}", pathname, e);
            }
            return null;
        }
    }

    @Override
    public FileResult<T> open(String pathname, int oflags) {
        if ("".equals(pathname)) {
            return FileResult.failed(UnixEmulator.ENOENT); // No such file or directory
        }

        if (IO.STDIN.equals(pathname)) {
            return FileResult.success(createStdin(oflags));
        }

        if (IO.STDOUT.equals(pathname) || IO.STDERR.equals(pathname)) {
            try {
                File stdio = new File(rootDir, pathname + ".txt");
                if (!stdio.exists() && !stdio.createNewFile()) {
                    throw new IOException("create new file failed: " + stdio);
                }
                return FileResult.success(createStdout(oflags, stdio, pathname));
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        }

        File file = new File(rootDir, pathname);
        if (resolveFileInRootDir(pathname) == null) {
            return FileResult.failed(UnixEmulator.EACCES);
        }
        return createFileIO(file, oflags, pathname);
    }

    protected abstract T createStdout(int oflags, File stdio, String pathname);

    protected abstract T createStdin(int oflags);

    private FileResult<T> createFileIO(File file, int oflags, String path) {
        boolean directory = hasDirectory(oflags);
        if (file.isFile() && directory || !file.exists() && file.getParentFile().isFile()) {
            return FileResult.failed(UnixEmulator.ENOTDIR);
        }

        boolean create = hasCreat(oflags);
        if (file.exists()) {
            if (create && hasExcl(oflags)) {
                return FileResult.failed(UnixEmulator.EEXIST);
            }
            if (file.isDirectory() && !directory && (create || (oflags & O_ACCMODE) != 0)) {
                return FileResult.failed(UnixEmulator.EISDIR);
            }
            return FileResult.success(file.isDirectory() ? createDirectoryFileIO(file, oflags, path) : createSimpleFileIO(file, oflags, path));
        }

        if (!create) {
            return FileResult.failed(UnixEmulator.ENOENT);
        }

        try {
            if (directory) {
                FileUtils.forceMkdir(file);
                onCreated(file);
                return FileResult.success(createDirectoryFileIO(file, oflags, path));
            } else {
                FileUtils.forceMkdir(file.getParentFile()); // see mkdir
                FileUtils.touch(file);
                onCreated(file);
                return FileResult.success(createSimpleFileIO(file, oflags, path));
            }
        } catch (IOException e) {
            throw new IllegalStateException("createNewFile failed: " + file, e);
        }
    }

    /**
     * The guest made the file, or the directory by opening it.
     */
    protected void onCreated(File file) {
        hostInodes.remove(getKey(file)); // of one that the host deleted
        getLinkInode(file).setCreated(getNewGroup(file));
    }

    /**
     * @return the group of a file that the guest makes
     */
    protected int getNewGroup(File file) {
        return 0;
    }

    /**
     * The file, the link or the directory is deleted next, by its name or because another one gets it.
     *
     * @return null when the guest has not asked about it
     */
    protected I beforeDelete(File file) {
        I inode = hostInodes.remove(getKey(file));
        if (inode != null) {
            inode.setDeleted();
        }
        return inode;
    }

    /**
     * The guest deleted it by its name.
     *
     * @param inode what {@link #beforeDelete(File)} gave
     */
    protected void onDeleted(File file, I inode, boolean directory) {
    }

    /**
     * @param replaced whether there was another one with the new name
     */
    protected void onRenamed(File oldFile, File newFile, boolean replaced) {
        File oldKey = getKey(oldFile), newKey = getKey(newFile);
        hostInodes.remove(newKey); // of one that the host deleted
        String oldPrefix = oldKey.getPath() + File.separator;
        Map<File, I> renamed = new HashMap<>();
        for (Iterator<Map.Entry<File, I>> iterator = hostInodes.entrySet().iterator(); iterator.hasNext(); ) {
            Map.Entry<File, I> entry = iterator.next();
            File key = entry.getKey();
            if (key.equals(oldKey)) {
                entry.getValue().updateChangeTime();
                renamed.put(newKey, entry.getValue());
                iterator.remove();
            } else if (key.getPath().startsWith(oldPrefix)) {
                renamed.put(new File(newKey, key.getPath().substring(oldPrefix.length())), entry.getValue());
                iterator.remove();
            }
        }
        for (Map.Entry<File, I> entry : renamed.entrySet()) {
            entry.getValue().setFile(entry.getKey());
        }
        hostInodes.putAll(renamed);
    }

    private static boolean exists(File file) {
        return Files.exists(file.toPath(), LinkOption.NOFOLLOW_LINKS);
    }

    /**
     * @return not for a link to a directory
     */
    protected static boolean isDirectory(File file) {
        return Files.isDirectory(file.toPath(), LinkOption.NOFOLLOW_LINKS);
    }

    /**
     * @return whether the guest sees nothing in the directory, which may have files of unidbg itself
     */
    private static boolean isEmpty(File dir) {
        return Objects.requireNonNull(dir.listFiles(new UnidbgFileFilter())).length == 0;
    }

    /**
     * Makes the parents too, where a device fails: the root directory does not have all the directories that a device has.
     */
    @Override
    public int mkdir(String path, int mode) {
        File dir = resolveFileInRootDir(path);
        if (emulator.getSyscallHandler().isVerbose()) {
            System.out.printf("mkdir '%s' with mode 0x%x from %s%n", path, mode, emulator.getContext().getLRPointer());
        }

        if (dir == null) {
            return -UnixEmulator.EACCES;
        }
        if (exists(dir)) {
            return -UnixEmulator.EEXIST;
        }
        if (dir.getParentFile().isFile()) {
            return -UnixEmulator.ENOTDIR;
        }
        if (!dir.mkdirs()) {
            return -UnixEmulator.EACCES;
        }
        onCreated(dir);
        getInode(dir).create(mode);
        return 0;
    }

    @Override
    public int rmdir(String path) {
        File dir = resolveFileInRootDir(path);
        if (emulator.getSyscallHandler().isVerbose()) {
            System.out.printf("rmdir '%s' from %s%n", path, emulator.getContext().getLRPointer());
        }

        if (dir == null) {
            return -UnixEmulator.EACCES;
        }
        if (!exists(dir)) {
            return -UnixEmulator.ENOENT;
        }
        if (!isDirectory(dir)) {
            return -UnixEmulator.ENOTDIR;
        }
        if (!isEmpty(dir)) {
            return -UnixEmulator.ENOTEMPTY;
        }
        return delete(dir);
    }

    private int delete(File file) {
        I inode = beforeDelete(file);
        boolean directory = isDirectory(file);
        try {
            if (directory) {
                FileUtils.deleteDirectory(file); // with the files of unidbg
            } else {
                Files.delete(file.toPath());
            }
            onDeleted(file, inode, directory);
            return 0;
        } catch (IOException e) {
            log.warn("The host does not delete {}", file, e);
            return -UnixEmulator.EACCES;
        }
    }

    protected abstract boolean hasCreat(int oflags);
    protected abstract boolean hasDirectory(int oflags);
    @SuppressWarnings("unused")
    protected abstract boolean hasAppend(int oflags);
    protected abstract boolean hasExcl(int oflags);

    @Override
    public int unlink(String path) {
        File file = resolveFileInRootDir(path);
        if (log.isDebugEnabled()) {
            log.debug("unlink path={}", path);
        }
        if (emulator.getSyscallHandler().isVerbose()) {
            System.out.printf("unlink '%s' from %s%n", path, emulator.getContext().getLRPointer());
        }

        if (file == null) {
            return -UnixEmulator.EACCES;
        }
        if (!exists(file)) {
            return -UnixEmulator.ENOENT;
        }
        if (isDirectory(file)) {
            return -UnixEmulator.EISDIR;
        }
        return delete(file);
    }

    @Override
    public File getRootDir() {
        return rootDir;
    }

    @Override
    public File createWorkDir() {
        File workDir = new File(rootDir, DEFAULT_WORK_DIR);
        if (!workDir.exists() && !workDir.mkdirs()) {
            throw new IllegalStateException("mkdirs failed: " + workDir);
        }
        return workDir;
    }

    @Override
    public int rename(String oldPath, String newPath) {
        File oldFile = resolveFileInRootDir(oldPath);
        File newFile = resolveFileInRootDir(newPath);

        if (oldFile == null || newFile == null) {
            return -UnixEmulator.EACCES;
        }
        if (!exists(oldFile)) {
            return -UnixEmulator.ENOENT;
        }

        try {
            boolean directory = isDirectory(oldFile);
            if (directory && newFile.getCanonicalPath().startsWith(oldFile.getCanonicalPath() + File.separator)) {
                return -UnixEmulator.EINVAL;
            }
            boolean replaced = exists(newFile);
            if (replaced) {
                if (Files.isSameFile(oldFile.toPath(), newFile.toPath())) {
                    return 0;
                }
                if (directory && !isDirectory(newFile)) {
                    return -UnixEmulator.ENOTDIR;
                }
                if (!directory && isDirectory(newFile)) {
                    return -UnixEmulator.EISDIR;
                }
                if (directory && !isEmpty(newFile)) {
                    return -UnixEmulator.ENOTEMPTY;
                }
                beforeDelete(newFile);
                if (directory) {
                    FileUtils.deleteDirectory(newFile);
                }
            }

            FileUtils.forceMkdir(newFile.getParentFile()); // see mkdir
            Files.move(oldFile.toPath(), newFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
            onRenamed(oldFile, newFile, replaced);

            if (emulator.getSyscallHandler().isVerbose()) {
                System.out.printf("rename '%s' to '%s' from %s%n", oldPath, newPath, emulator.getContext().getLRPointer());
            }
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        return 0;
    }
}
