package com.github.unidbg.file.linux;

import com.github.unidbg.AndroidEmulator;
import com.github.unidbg.Emulator;
import com.github.unidbg.file.BaseFileSystem;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.FileSystem;
import com.github.unidbg.linux.AndroidElfLoader;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.linux.android.LogCatHandler;
import com.github.unidbg.linux.file.ByteArrayFileIO;
import com.github.unidbg.linux.file.DirectoryFileIO;
import com.github.unidbg.linux.file.DirectoryFileIO.DirectoryEntry;
import com.github.unidbg.linux.file.FifoFileIO;
import com.github.unidbg.linux.file.LinkFileIO;
import com.github.unidbg.linux.file.MapsFileIO;
import com.github.unidbg.linux.file.NullFileIO;
import com.github.unidbg.linux.file.SimpleFileIO;
import com.github.unidbg.linux.file.Stdin;
import com.github.unidbg.linux.file.Stdout;
import com.github.unidbg.linux.file.ThreadNameFileIO;
import com.github.unidbg.linux.syscall.Credentials;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import org.apache.commons.io.FileUtils;

import java.io.File;
import java.io.IOException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

public class LinuxFileSystem extends BaseFileSystem<AndroidFileIO, Inode> implements FileSystem<AndroidFileIO>, IOConstants {

    public LinuxFileSystem(Emulator<AndroidFileIO> emulator, File rootDir) {
        super(emulator, rootDir);
    }

    private final Map<String, String> otherNames = new HashMap<>();

    {
        addOtherName("/data/user/0", "/data/data");
    }

    /**
     * For what is a link or is mounted twice on a device.
     *
     * @param path which leads to the directory unless the root directory has it
     */
    public final void addOtherName(String path, String directory) {
        otherNames.put(path, directory);
    }

    @Override
    protected String getOtherName(String path) {
        return otherNames.get(path);
    }

    private final FileEvents events = new FileEvents(this::findInode);

    public FileEvents getEvents() {
        return events;
    }

    @Override
    protected Inode createInode(long number, File file, String path) {
        return new Inode(number, file, path == null ? ROOT : getOwner(path));
    }

    private static final int ROOT = 0, SYSTEM = 1000;

    /**
     * @return whom a file belongs to that the guest did not make: the directories of apps have only those of this one
     */
    private int getOwner(String path) {
        if (path.startsWith("/data/data/") || path.startsWith("/data/user/") || path.startsWith("/data/user_de/") || path.startsWith("/proc/self")) {
            return getCredentials().getUid();
        }
        return path.startsWith("/data/app/") ? SYSTEM : ROOT;
    }

    private Credentials getCredentials() {
        return ((AndroidSyscallHandler) emulator.getSyscallHandler()).getCredentials();
    }

    @Override
    protected int getNewOwner() {
        return getCredentials().getFileUid();
    }

    @Override
    protected int getNewGroup(File file) {
        return getCredentials().getFileGid();
    }

    /**
     * The directory of the process has two names.
     */
    @Override
    public Inode getInode(String path) {
        String process = "/proc/" + emulator.getPid();
        return super.getInode(path.equals(process) || path.startsWith(process + "/") ? "/proc/self" + path.substring(process.length()) : path);
    }

    @Override
    protected void onCreated(File file) {
        super.onCreated(file);
        if (events.isUsed()) {
            events.onCreated(getKey(file), isDirectory(file));
        }
    }

    @Override
    protected void onLinked(File file, File link) {
        super.onLinked(file, link);
        if (events.isUsed()) {
            events.onLinked(getInode(file), getKey(link));
        }
    }

    @Override
    protected Inode beforeDelete(File file) {
        Inode inode = super.beforeDelete(file);
        if (inode != null) {
            inode.setLastFile(getKey(file));
        }
        return inode;
    }

    @Override
    protected void onDeleted(File file, Inode inode, boolean directory) {
        if (events.isUsed()) {
            events.onDeleted(getKey(file), inode, directory);
        }
    }

    @Override
    protected void onRenamed(File oldFile, File newFile, boolean replaced, Inode target) {
        super.onRenamed(oldFile, newFile, replaced, target);
        if (events.isUsed()) {
            events.onRenamed(getKey(oldFile), getKey(newFile), target, isDirectory(newFile));
        }
    }

    @Override
    protected AndroidFileIO createLinkFileIO(File file, String path, String target) {
        return new LinkFileIO(file, path, target);
    }

    @Override
    protected FileResult<AndroidFileIO> openLink(File file, int oflags, String path) {
        return (oflags & (O_PATH | O_DIRECTORY)) == O_PATH ? FileResult.success(getLink(path)) : super.openLink(file, oflags, path);
    }

    @Override
    protected boolean isFollowing(int oflags) {
        return (oflags & O_NOFOLLOW) == 0;
    }

    @Override
    protected boolean opensDirectoryWithCreat() {
        return false;
    }

    /**
     * A link stays one here with a slash after it, and is no directory.
     */
    @Override
    public int rmdir(String path) {
        return super.rmdir(path.length() > 1 && path.endsWith("/") ? path.substring(0, path.length() - 1) : path);
    }

    private static final int R_OK = 4, W_OK = 2;

    /**
     * @return whether the permissions that the guest gave the file keep the process from opening it
     */
    public boolean isRefused(String path, int oflags) {
        if ((oflags & O_PATH) != 0 || hasCreat(oflags) && hasExcl(oflags) || getCredentials().isRoot()) {
            return false;
        }
        int mode = oflags & IOConstants.O_ACCMODE;
        int access = (mode == IOConstants.O_WRONLY ? 0 : R_OK) | (mode == IOConstants.O_RDONLY && (oflags & IOConstants.O_TRUNC) == 0 ? 0 : W_OK);
        Inode inode = findInode(path, isFollowing(oflags));
        return inode != null && getCredentials().isRefused(inode, access);
    }

    @Override
    public FileResult<AndroidFileIO> open(String pathname, int oflags) {
        if (hasCreat(oflags) && !hasDirectory(oflags) && pathname.endsWith("/")) {
            return FileResult.failed(UnixEmulator.EISDIR);
        }
        if ("/dev/tty".equals(pathname)) {
            return FileResult.success(new NullFileIO(pathname));
        }
        if ("/proc/self/auxv".equals(pathname) || ("/proc/" + emulator.getPid() + "/auxv").equals(pathname)) {
            return FileResult.success(new ByteArrayFileIO(oflags, pathname, ((AndroidElfLoader) emulator.getMemory()).getAuxv()));
        }
        String process = "/proc/" + emulator.getPid() + "/";
        String name = pathname.startsWith(process) ? "/proc/self/" + pathname.substring(process.length()) : pathname;
        AndroidFileIO file = openMaps(name, oflags, pathname);
        if (file == null && !exists(pathname)) {
            file = openProcess(name, oflags, pathname);
        }
        return file == null ? super.open(pathname, oflags) : FileResult.success(file);
    }

    /**
     * It tells of the libraries that are loaded here, so a file under the root directory does not take its place. An
     * {@link com.github.unidbg.file.IOResolver} does.
     *
     * @return null when the path is none of a maps file
     */
    private AndroidFileIO openMaps(String name, int oflags, String pathname) {
        if ("/proc/self/maps".equals(name)) { // older kernels tell other things in it than in that of the main thread
            return new MapsFileIO(emulator, oflags, pathname, emulator.getMemory().getLoadedModules());
        }
        int tid = name.endsWith("/maps") ? getThread(name) : -1;
        return tid == -1 ? null : new MapsFileIO(emulator, oflags, pathname, emulator.getMemory().getLoadedModules(), tid);
    }

    private static final String PROCESS = "/proc/self/", TASKS = PROCESS + "task/";
    private static final String[] THREAD_FILES = {"comm", "maps", "stat", "statm", "status"};

    /**
     * @return the thread in whose directory in /proc/self/task the file is, -1 for none
     */
    private int getThread(String path) {
        int end = path.lastIndexOf('/');
        if (!path.startsWith(TASKS) || end < TASKS.length()) {
            return -1;
        }
        String id = path.substring(TASKS.length(), end);
        return AndroidSyscallHandler.getThreadIds(emulator).filter(tid -> id.equals(Integer.toString(tid))).findFirst().orElse(-1);
    }

    /**
     * @param name     the path with self in place of the id of the process
     * @param pathname the path that the guest has
     * @return null when it is none of the files of the process that are known here
     */
    private AndroidFileIO openProcess(String name, int oflags, String pathname) {
        if (getThread(name + "/") != -1) {
            return new DirectoryFileIO(oflags, pathname, Arrays.stream(THREAD_FILES).map(entry -> new DirectoryEntry(true, entry)).toArray(DirectoryEntry[]::new));
        }
        int tid = getThread(name);
        if (!name.startsWith(PROCESS) || tid == -1 && name.indexOf('/', PROCESS.length()) != -1) {
            return null;
        }
        String file = name.substring(name.lastIndexOf('/') + 1);
        if ("comm".equals(file)) {
            return new ThreadNameFileIO(oflags, pathname, emulator, tid == -1 ? emulator.getPid() : tid);
        }
        byte[] content = ((AndroidSyscallHandler) emulator.getSyscallHandler()).getProcessFiles().read((AndroidEmulator) emulator, file, Math.max(tid, 0));
        return content == null ? null : new ByteArrayFileIO(oflags, pathname, content);
    }

    public LogCatHandler getLogCatHandler() {
        return null;
    }

    @Override
    protected void initialize(File rootDir) throws IOException {
        super.initialize(rootDir);

        FileUtils.forceMkdir(new File(rootDir, "system"));
        FileUtils.forceMkdir(new File(rootDir, "data"));
    }

    @Override
    public AndroidFileIO createSimpleFileIO(File file, int oflags, String path) {
        Inode inode = getInode(file, path);
        return inode.getPipe() == null ? new SimpleFileIO(oflags, file, path) : new FifoFileIO(oflags, inode, path);
    }

    @Override
    public AndroidFileIO createDirectoryFileIO(File file, int oflags, String path) {
        return new DirectoryFileIO(oflags, path, file);
    }

    @Override
    public AndroidFileIO createByteArrayFileIO(byte[] data, int oflags, String path) {
        return new ByteArrayFileIO(oflags, path, data);
    }

    @Override
    protected AndroidFileIO createStdin(int oflags) {
        return new Stdin(oflags);
    }

    @Override
    protected AndroidFileIO createStdout(int oflags, File stdio, String pathname) {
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
}
