package com.github.unidbg.file.linux;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.BaseFileSystem;
import com.github.unidbg.file.FileResult;
import com.github.unidbg.file.FileSystem;
import com.github.unidbg.linux.AndroidElfLoader;
import com.github.unidbg.linux.AndroidSyscallHandler;
import com.github.unidbg.linux.android.LogCatHandler;
import com.github.unidbg.linux.file.ByteArrayFileIO;
import com.github.unidbg.linux.file.DirectoryFileIO;
import com.github.unidbg.linux.file.FifoFileIO;
import com.github.unidbg.linux.file.LinkFileIO;
import com.github.unidbg.linux.file.MapsFileIO;
import com.github.unidbg.linux.file.NullFileIO;
import com.github.unidbg.linux.file.SimpleFileIO;
import com.github.unidbg.linux.file.Stdin;
import com.github.unidbg.linux.file.Stdout;
import com.github.unidbg.linux.file.ThreadNameFileIO;
import com.github.unidbg.thread.ThreadDispatcher;
import com.github.unidbg.unix.IO;
import com.github.unidbg.unix.UnixEmulator;
import org.apache.commons.io.FileUtils;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;

public class LinuxFileSystem extends BaseFileSystem<AndroidFileIO, Inode> implements FileSystem<AndroidFileIO>, IOConstants {

    public LinuxFileSystem(Emulator<AndroidFileIO> emulator, File rootDir) {
        super(emulator, rootDir);
    }

    private final FileEvents events = new FileEvents(this::findInode);

    public FileEvents getEvents() {
        return events;
    }

    @Override
    protected Inode createInode(long number, File file) {
        return new Inode(number, file);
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
        int tid = getThread(name, "maps");
        return tid == -1 ? null : new MapsFileIO(emulator, oflags, pathname, emulator.getMemory().getLoadedModules(), tid);
    }

    /**
     * @return the thread that has the file of this name in /proc/self/task, -1 for none
     */
    private int getThread(String path, String name) {
        final String tasks = "/proc/self/task/";
        final int end = path.lastIndexOf('/');
        if (!path.startsWith(tasks) || end <= tasks.length() || !path.substring(end + 1).equals(name)) {
            return -1;
        }
        int tid = Integer.parseInt(path.substring(tasks.length(), end));
        return tid == emulator.getPid() || emulator.getThreadDispatcher().getTask(tid) != null ? tid : -1;
    }

    /**
     * @param name     the path with self in place of the id of the process
     * @param pathname the path that the guest has
     * @return null when it is none of the files of the process that are known here
     */
    private AndroidFileIO openProcess(String name, int oflags, String pathname) {
        if ("/proc/self/stat".equals(name)) {
            return new ByteArrayFileIO(oflags, pathname, getProcessStat().getBytes(StandardCharsets.UTF_8));
        }
        if ("/proc/self/cmdline".equals(name)) {
            String commandLine = ((AndroidElfLoader) emulator.getMemory()).getCommandLine();
            return new ByteArrayFileIO(oflags, pathname, commandLine.getBytes(StandardCharsets.UTF_8));
        }
        int tid = "/proc/self/comm".equals(name) ? emulator.getPid() : getThread(name, "comm");
        return tid == -1 ? null : new ThreadNameFileIO(oflags, pathname, emulator, tid);
    }

    /** What the clock of the times in it has: the USER_HZ of Linux is 100 */
    private static final long NANOS_PER_TICK = 10000000L;

    /**
     * What is not known of the process is 0.
     */
    private String getProcessStat() {
        AndroidSyscallHandler handler = (AndroidSyscallHandler) emulator.getSyscallHandler();
        String name = handler.getThreadName(emulator, emulator.getPid());
        ThreadDispatcher dispatcher = emulator.getThreadDispatcher();
        long[] fields = new long[53]; // counted from 1, of which the first three are no numbers here
        fields[4] = handler.getProcessIds().getParent();
        fields[5] = handler.getProcessIds().getGroup();
        fields[6] = handler.getProcessIds().getSession();
        fields[8] = -1; // tpgid
        fields[14] = dispatcher.getRunNanos() / NANOS_PER_TICK; // utime
        int priority = handler.getScheduling().getPriority(emulator, 0, emulator.getPid());
        fields[18] = 40 - priority; // priority
        fields[19] = 20 - priority; // nice
        fields[20] = Math.max(dispatcher.getTaskCount(), 1); // num_threads
        fields[25] = -1; // rsslim
        fields[28] = ((AndroidElfLoader) emulator.getMemory()).getStackStart(); // startstack
        fields[38] = 17; // exit_signal
        StringBuilder builder = new StringBuilder();
        builder.append(emulator.getPid()).append(" (").append(name).append(") R");
        for (int i = 4; i < fields.length; i++) {
            builder.append(' ').append(i == 8 ? Long.toString(fields[i]) : Long.toUnsignedString(fields[i]));
        }
        return builder.append('\n').toString();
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
        Inode inode = getInode(file);
        return inode.getPipe() == null ? new SimpleFileIO(oflags, file, path) : new FifoFileIO(oflags, inode, path);
    }

    @Override
    public AndroidFileIO createDirectoryFileIO(File file, int oflags, String path) {
        return new DirectoryFileIO(oflags, path, file);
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
