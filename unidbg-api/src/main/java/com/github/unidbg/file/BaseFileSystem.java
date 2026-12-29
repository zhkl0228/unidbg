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
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystemException;
import java.nio.file.FileSystemLoopException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.NotDirectoryException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.ToIntFunction;

public abstract class BaseFileSystem<T extends NewFileIO, I extends BaseInode> implements FileSystem<T> {

    /**
     * The mask of O_RDONLY, which is 0, O_WRONLY and O_RDWR, the same on Linux and Darwin.
     */
    private static final int O_ACCMODE = 3;

    private static final Logger log = LoggerFactory.getLogger(BaseFileSystem.class);

    protected final Emulator<T> emulator;
    protected final File rootDir;
    private final Path realRoot;

    public BaseFileSystem(Emulator<T> emulator, File rootDir) {
        this.emulator = emulator;
        this.rootDir = rootDir;

        try {
            initialize(this.rootDir);
            realRoot = this.rootDir.toPath().toRealPath();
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
     * The paths of the guest for those of them that are outside of the root directory, as a resolver gives them.
     */
    private final Map<File, String> outerPaths = new HashMap<>();
    /**
     * Of those that are in memory only, by the path of the guest.
     */
    private final Map<String, I> memoryInodes = new HashMap<>();
    private long lastInode = 20; // more than those that the file system has for itself

    /**
     * @param file on the host, null for one that is in memory only
     * @param path of the guest, null when only a file outside of the root directory is known
     */
    protected abstract I createInode(long number, File file, String path);

    private I createHostInode(File key, String path) {
        return createInode(++lastInode, key, key.toPath().startsWith(realRoot) ? getGuestPath(realRoot, key) : path);
    }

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
        return getInode(file, null);
    }

    /**
     * @param path of the guest, by which it finds a file that is not in the root directory
     */
    public final I getInode(File file, String path) {
        try {
            File realFile = getRealFile(file);
            if (path != null && !realFile.toPath().startsWith(realRoot)) {
                outerPaths.putIfAbsent(realFile, path);
            }
            return hostInodes.computeIfAbsent(realFile, key -> createHostInode(key, path));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * @param path of the guest, for a file or a directory that is not on the host
     */
    public I getInode(String path) {
        return memoryInodes.computeIfAbsent(path, key -> createInode(++lastInode, null, key));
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
        return hostInodes.computeIfAbsent(getKey(file), key -> createHostInode(key, null));
    }

    /**
     * @param key see {@link #getKey(File)}
     * @return null when the guest has not asked about it
     */
    protected final I findInode(File key) {
        return hostInodes.get(key);
    }

    /**
     * @param key  see {@link #getKey(File)}
     * @param path of the guest
     */
    protected final boolean isAt(File key, String path) {
        return realRoot.resolve(path.substring(1)).equals(key.toPath());
    }

    /**
     * @return the path of the guest, null when it has not asked about a file with that number, or when the host does not have
     * it any more
     */
    protected final String findPath(long number) {
        for (Map.Entry<File, I> entry : hostInodes.entrySet()) {
            File file = entry.getKey();
            Path path = file.toPath();
            if (entry.getValue().getNumber() == number && Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
                return path.startsWith(realRoot) ? getGuestPath(realRoot, file) : outerPaths.get(file);
            }
        }
        for (Map.Entry<String, I> entry : memoryInodes.entrySet()) {
            if (entry.getValue().getNumber() == number) {
                return entry.getKey();
            }
        }
        return null;
    }

    /**
     * More than Darwin follows, as many as Linux.
     */
    private static final int MAX_LINKS = 40;

    /**
     * Where a path of the guest leads to on the host.
     */
    private static final class Location {
        private final File file;
        private final boolean linked; // whether there was a link on the way

        private Location(File file, boolean linked) {
            this.file = file;
            this.linked = linked;
        }
    }

    /**
     * Goes through a path as the kernel of the guest does. The host must not follow the links in it: those that the guest
     * makes have its own paths, which mean another file there, or one outside of the root directory.
     *
     * @param follow whether a link at the end is followed too, which one with a slash after it always is
     * @return a file that need not exist, nor the directory it is in. Its path has no link in it.
     */
    private Location locate(String path, boolean follow) throws FileSystemException {
        if (path.isEmpty()) {
            throw new NoSuchFileException(path);
        }
        Deque<String> names = new ArrayDeque<>();
        if (path.endsWith("/")) {
            names.push(".");
        }
        pushNames(names, path);
        Deque<File> parents = new ArrayDeque<>();
        File file = rootDir;
        boolean missing = false; // so that nothing below it exists either
        int links = 0;
        while (!names.isEmpty()) {
            String name = names.pop();
            if (".".equals(name)) {
                continue;
            }
            if ("..".equals(name)) {
                if (!parents.isEmpty()) { // else it is the root directory, which is its own parent
                    file = parents.pop();
                }
                missing = false;
                continue;
            }
            parents.push(file);
            file = new File(file, name);
            BasicFileAttributes attributes = missing ? null : readAttributes(file);
            String target = attributes == null ? getOtherName(getGuestPath(rootDir.toPath(), file)) :
                    attributes.isSymbolicLink() && (follow || !names.isEmpty()) ? readLink(file) : null;
            if (target != null) {
                if (++links > MAX_LINKS) {
                    throw new FileSystemLoopException(path);
                }
                missing = false;
                file = parents.pop();
                if (target.startsWith("/")) {
                    parents.clear();
                    file = rootDir;
                }
                pushNames(names, target);
            } else if (attributes == null) {
                missing = true;
            } else if (attributes.isRegularFile() && !names.isEmpty()) {
                throw new NotDirectoryException(path);
            }
        }
        return new Location(file, links > 0);
    }

    /**
     * @param path of the guest, which the root directory does not have
     * @return that of a directory which the system also has there, null for none
     */
    protected String getOtherName(String path) {
        return null;
    }

    private static void pushNames(Deque<String> names, String path) {
        String[] array = path.split("/");
        for (int i = array.length - 1; i >= 0; i--) {
            if (!array[i].isEmpty()) {
                names.push(array[i]);
            }
        }
    }

    /**
     * @return of a link its own, null when there is no such file
     */
    private static BasicFileAttributes readAttributes(File file) throws FileSystemException {
        try {
            return Files.readAttributes(file.toPath(), BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        } catch (NoSuchFileException e) {
            return null;
        } catch (InvalidPathException e) { // Windows does not allow every character
            throw new AccessDeniedException(file.getPath(), null, e.getReason());
        } catch (FileSystemException e) {
            throw e;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private static final int NAME_MAX = 255;

    /**
     * @return the errno of a path that {@link #locate(String, boolean)} does not get to the end of
     */
    private static int getErrno(FileSystemException e) {
        log.debug("The path leads nowhere", e);
        if (e instanceof FileSystemLoopException) {
            return UnixEmulator.ELOOP;
        }
        if (e instanceof NotDirectoryException) {
            return UnixEmulator.ENOTDIR;
        }
        if (new File(e.getFile()).getName().getBytes(StandardCharsets.UTF_8).length > NAME_MAX) {
            return UnixEmulator.ENAMETOOLONG;
        }
        return e instanceof NoSuchFileException ? UnixEmulator.ENOENT : UnixEmulator.EACCES;
    }

    /**
     * @param link on the host. One that was made there may have the path of the root directory in it.
     */
    private String readLink(File link) {
        String target;
        try {
            target = toGuestSeparators(Files.readSymbolicLink(link.toPath()).toString());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        for (Path root : new Path[]{rootDir.toPath().toAbsolutePath().normalize(), realRoot}) {
            String prefix = toGuestSeparators(root.toString());
            if (target.equals(prefix)) {
                return "/";
            }
            if (target.startsWith(prefix + "/")) {
                return target.substring(prefix.length());
            }
        }
        return target;
    }

    private static String toGuestSeparators(String path) {
        return path.replace(File.separatorChar, '/');
    }

    @Override
    public final String readLink(String path) {
        try {
            File file = locate(path, false).file;
            return Files.isSymbolicLink(file.toPath()) ? readLink(file) : null;
        } catch (FileSystemException e) {
            log.debug("readLink path={}", path, e);
            return null; // open has the errno
        }
    }

    @Override
    public final T getLink(String path) {
        try {
            File file = locate(path, false).file;
            return Files.isSymbolicLink(file.toPath()) ? createLinkFileIO(file, path, readLink(file)) : null;
        } catch (FileSystemException e) {
            log.debug("getLink path={}", path, e);
            return null; // open has the errno
        }
    }

    /**
     * @param target what the link has
     */
    protected abstract T createLinkFileIO(File file, String path, String target);

    @Override
    public final String followLinks(String path) {
        return followLinks(path, true);
    }

    /**
     * @param last whether one at the end is followed too
     */
    private String followLinks(String path, boolean last) {
        try {
            Location location = locate(path, last);
            return location.linked ? getGuestPath(rootDir.toPath(), location.file) : null;
        } catch (FileSystemException e) {
            log.debug("followLinks path={}", path, e);
            return null; // open has the errno
        }
    }

    private static String getGuestPath(Path root, File file) {
        return "/" + toGuestSeparators(root.relativize(file.toPath()).toString());
    }

    /**
     * @return where the guest has a file of the host
     */
    protected final String getGuestPath(File file) {
        return getGuestPath(realRoot, getKey(file));
    }

    @Override
    public final String normalize(String path) {
        if (path.isEmpty()) {
            return path;
        }
        boolean absolute = path.startsWith("/");
        Deque<String> rest = new ArrayDeque<>();
        pushNames(rest, path);
        List<String> names = new ArrayList<>();
        while (!rest.isEmpty()) {
            String name = rest.pop();
            if (".".equals(name)) {
                continue;
            }
            if (!"..".equals(name)) {
                names.add(name);
                continue;
            }
            if (names.isEmpty()) {
                continue; // the root directory is its own parent
            }
            String target = followLinks("/" + String.join("/", names));
            if (target != null) {
                names.clear();
                Collections.addAll(names, target.substring(1).split("/"));
            }
            names.remove(names.size() - 1);
        }
        if (names.isEmpty()) {
            return absolute ? "/" : ".";
        }
        return (absolute ? "/" : "") + String.join("/", names) + (path.endsWith("/") ? "/" : "");
    }

    @Override
    public final String getPath(T file) {
        BaseInode inode = file.getInode(emulator);
        File newName = inode == null ? null : inode.getNewName();
        if (newName != null && newName.toPath().startsWith(realRoot)) {
            return getGuestPath(realRoot, newName);
        }
        String path = normalize("/" + file.getPath() + "/."); // without a slash at the end
        String target = followLinks(path, inode == null || !inode.isSymbolicLink());
        return target == null ? path : target;
    }

    /**
     * @return whether the host has it, or a link that leads to one it has
     */
    public final boolean exists(String path) {
        try {
            return locate(path, true).file.exists();
        } catch (FileSystemException e) {
            log.debug("exists path={}", path, e);
            return false; // open has the errno
        }
    }

    /**
     * @param path   of the guest
     * @param follow whether a link at the end is followed
     * @return null when the host does not have the file
     */
    protected final I findInode(String path, boolean follow) {
        try {
            File file = locate(path, follow).file;
            return exists(file) ? getLinkInode(file) : null;
        } catch (FileSystemException e) {
            log.debug("findInode path={}", path, e);
            return null; // open has the errno
        }
    }

    @Override
    public FileResult<T> open(String pathname, int oflags) {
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

        boolean follow = isFollowing(oflags) && !(hasCreat(oflags) && hasExcl(oflags));
        try {
            return createFileIO(locate(pathname, follow).file, oflags, pathname);
        } catch (FileSystemException e) {
            return FileResult.failed(getErrno(e));
        }
    }

    /**
     * @return whether O_CREAT does not matter for a directory that is there, which the guest opens to read
     */
    protected abstract boolean opensDirectoryWithCreat();

    /**
     * The guest opens a symbolic link with flags that do not follow it.
     */
    protected FileResult<T> openLink(File file, int oflags, String path) {
        return FileResult.failed(hasDirectory(oflags) ? UnixEmulator.ENOTDIR : UnixEmulator.ELOOP);
    }

    protected abstract T createStdout(int oflags, File stdio, String pathname);

    protected abstract T createStdin(int oflags);

    private FileResult<T> createFileIO(File file, int oflags, String path) {
        boolean create = hasCreat(oflags);
        if (Files.isSymbolicLink(file.toPath())) {
            return create && hasExcl(oflags) ? FileResult.failed(UnixEmulator.EEXIST) : openLink(file, oflags, path);
        }
        boolean directory = hasDirectory(oflags);
        if (file.isFile() && directory) {
            return FileResult.failed(UnixEmulator.ENOTDIR);
        }

        if (file.exists()) {
            if (create && hasExcl(oflags)) {
                return FileResult.failed(UnixEmulator.EEXIST);
            }
            if (file.isDirectory() && !directory && ((oflags & O_ACCMODE) != 0 || create && !opensDirectoryWithCreat())) {
                return FileResult.failed(UnixEmulator.EISDIR);
            }
            return FileResult.success(file.isDirectory() ? createDirectoryFileIO(file, oflags, path) : createSimpleFileIO(file, oflags, path));
        }

        if (!create || path.endsWith("/") && !directory) {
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
        getLinkInode(file).setCreated(getNewOwner(), getNewGroup(file));
    }

    /**
     * @return whom a file belongs to that the guest makes
     */
    protected int getNewOwner() {
        return 0;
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
        File key = getKey(file);
        I inode = hostInodes.remove(key);
        if (inode != null) {
            inode.removeLink(key);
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
     * @param target   what {@link #beforeDelete(File)} gave for that one, null without one
     */
    protected void onRenamed(File oldFile, File newFile, boolean replaced, I target) {
        File oldKey = getKey(oldFile), newKey = getKey(newFile);
        hostInodes.remove(newKey); // of one that the host deleted
        String oldPrefix = oldKey.getPath() + File.separator;
        Map<File, File> renamed = new HashMap<>();
        for (Map.Entry<File, I> entry : hostInodes.entrySet()) {
            File key = entry.getKey();
            if (key.equals(oldKey)) {
                entry.getValue().updateChangeTime();
                renamed.put(key, newKey);
            } else if (key.getPath().startsWith(oldPrefix)) {
                renamed.put(key, new File(newKey, key.getPath().substring(oldPrefix.length())));
            }
        }
        for (Map.Entry<File, File> entry : renamed.entrySet()) {
            I inode = hostInodes.remove(entry.getKey());
            inode.rename(entry.getKey(), entry.getValue());
            hostInodes.put(entry.getValue(), inode);
        }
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
     * A call for a name in the file system, which may be that of a link.
     *
     * @param call gives 0 or a negative errno
     * @return what the call gives, or the errno of a path that leads nowhere
     */
    private int callFile(String path, ToIntFunction<File> call) {
        try {
            return call.applyAsInt(locate(path, false).file);
        } catch (FileSystemException e) {
            return -getErrno(e);
        }
    }

    /**
     * Makes the parents too, where a device fails: the root directory does not have all the directories that a device has.
     */
    @Override
    public int mkdir(String path, int mode) {
        if (emulator.getSyscallHandler().isVerbose()) {
            System.out.printf("mkdir '%s' with mode 0x%x from %s%n", path, mode, emulator.getContext().getLRPointer());
        }
        return callFile(path, dir -> {
            if (exists(dir)) {
                return -UnixEmulator.EEXIST;
            }
            if (!dir.mkdirs()) {
                return -UnixEmulator.EACCES;
            }
            onCreated(dir);
            getInode(dir).create(mode);
            return 0;
        });
    }

    @Override
    public int rmdir(String path) {
        if (emulator.getSyscallHandler().isVerbose()) {
            System.out.printf("rmdir '%s' from %s%n", path, emulator.getContext().getLRPointer());
        }
        return callFile(path, dir -> {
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
        });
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

    /**
     * @return whether a symbolic link at the end of the path is followed
     */
    protected abstract boolean isFollowing(int oflags);

    @Override
    public int unlink(String path) {
        if (log.isDebugEnabled()) {
            log.debug("unlink path={}", path);
        }
        if (emulator.getSyscallHandler().isVerbose()) {
            System.out.printf("unlink '%s' from %s%n", path, emulator.getContext().getLRPointer());
        }
        return callFile(path, file -> {
            if (!exists(file)) {
                return -UnixEmulator.ENOENT;
            }
            if (isDirectory(file)) {
                return -UnixEmulator.EISDIR;
            }
            return delete(file);
        });
    }

    /**
     * The link on the host has the target as it is, which leads nowhere there when it begins at the root directory.
     */
    @Override
    public int symlink(String target, String path) {
        if (emulator.getSyscallHandler().isVerbose()) {
            System.out.printf("symlink '%s' to '%s' from %s%n", path, target, emulator.getContext().getLRPointer());
        }
        if (target.isEmpty()) {
            return -UnixEmulator.ENOENT;
        }
        return makeLink(path, link -> {
            Files.createSymbolicLink(link.toPath(), Paths.get(target));
            onCreated(link);
        });
    }

    @Override
    public int link(String path, String newPath, boolean follow) {
        if (emulator.getSyscallHandler().isVerbose()) {
            System.out.printf("link '%s' to '%s' from %s%n", newPath, path, emulator.getContext().getLRPointer());
        }
        File file;
        try {
            file = locate(path, follow).file;
        } catch (FileSystemException e) {
            return -getErrno(e);
        }
        if (!exists(file)) {
            return -UnixEmulator.ENOENT;
        }
        if (isDirectory(file)) {
            return -UnixEmulator.EPERM;
        }
        return makeLink(newPath, link -> {
            if (Files.isSymbolicLink(file.toPath())) { // of which not every host makes a hard link
                Files.createSymbolicLink(link.toPath(), Files.readSymbolicLink(file.toPath()));
                onCreated(link);
            } else {
                Files.createLink(link.toPath(), file.toPath());
                onLinked(file, link);
            }
        });
    }

    private interface LinkMaker {
        void make(File link) throws IOException;
    }

    private int makeLink(String path, LinkMaker maker) {
        return callFile(path, link -> {
            if (exists(link)) {
                return -UnixEmulator.EEXIST;
            }
            if (path.endsWith("/")) {
                return -UnixEmulator.ENOENT;
            }
            try {
                FileUtils.forceMkdir(link.getParentFile()); // see mkdir
                maker.make(link);
                return 0;
            } catch (IOException | UnsupportedOperationException | InvalidPathException e) { // Windows wants a privilege for a symbolic link
                log.warn("The host does not make the link {}", link, e);
                return -UnixEmulator.EPERM;
            }
        });
    }

    /**
     * The guest gave the file another name.
     */
    protected void onLinked(File file, File link) {
        File key = getKey(link);
        hostInodes.remove(key); // of one that the host deleted
        I inode = getInode(file);
        inode.addLink(key);
        hostInodes.put(key, inode);
    }

    @Override
    public File getRootDir() {
        return rootDir;
    }

    @Override
    public int rename(String oldPath, String newPath) {
        if (emulator.getSyscallHandler().isVerbose()) {
            System.out.printf("rename '%s' to '%s' from %s%n", oldPath, newPath, emulator.getContext().getLRPointer());
        }
        return callFile(oldPath, oldFile -> callFile(newPath, newFile -> rename(oldFile, newFile)));
    }

    /**
     * @return whether both are names of one file. Two links with the same target are not.
     */
    private static boolean isSameFile(File file, File other) throws IOException {
        if (Files.isSymbolicLink(file.toPath()) || Files.isSymbolicLink(other.toPath())) {
            return file.equals(other);
        }
        return Files.isSameFile(file.toPath(), other.toPath());
    }

    private int rename(File oldFile, File newFile) {
        if (!exists(oldFile)) {
            return -UnixEmulator.ENOENT;
        }

        try {
            boolean directory = isDirectory(oldFile);
            if (directory && newFile.getPath().startsWith(oldFile.getPath() + File.separator)) {
                return -UnixEmulator.EINVAL;
            }
            boolean replaced = exists(newFile);
            I target = null;
            if (replaced) {
                if (isSameFile(oldFile, newFile)) {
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
                target = beforeDelete(newFile);
                if (directory) {
                    FileUtils.deleteDirectory(newFile);
                }
            }

            FileUtils.forceMkdir(newFile.getParentFile()); // see mkdir
            Files.move(oldFile.toPath(), newFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
            onRenamed(oldFile, newFile, replaced, target);
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
        return 0;
    }
}
