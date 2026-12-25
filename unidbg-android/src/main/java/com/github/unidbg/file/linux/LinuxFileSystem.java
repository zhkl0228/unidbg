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
import com.github.unidbg.linux.file.MapsFileIO;
import com.github.unidbg.linux.file.NullFileIO;
import com.github.unidbg.linux.file.SimpleFileIO;
import com.github.unidbg.linux.file.Stdin;
import com.github.unidbg.linux.file.Stdout;
import com.github.unidbg.linux.file.ThreadNameFileIO;
import com.github.unidbg.thread.ThreadDispatcher;
import com.github.unidbg.unix.IO;
import org.apache.commons.io.FileUtils;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

public class LinuxFileSystem extends BaseFileSystem<AndroidFileIO> implements FileSystem<AndroidFileIO>, IOConstants {

    public LinuxFileSystem(Emulator<AndroidFileIO> emulator, File rootDir) {
        super(emulator, rootDir);
    }

    /**
     * Of the files and directories on the host that the guest has asked about, also outside of the root directory.
     */
    private final Map<File, Inode> hostInodes = new HashMap<>();
    /**
     * Of those that are in memory only, by the path of the guest.
     */
    private final Map<String, Inode> memoryInodes = new HashMap<>();
    private long lastInode = 10; // of those that ext4 has for itself

    /**
     * For a file that exists not the canonical path, which Java 8 remembers for a while: a link may lead elsewhere by now.
     */
    private static File getRealFile(File file) throws IOException {
        return file.exists() ? file.toPath().toRealPath().toFile() : file.getCanonicalFile();
    }

    /**
     * @param file on the host. A link gives what it leads to.
     */
    public final Inode getInode(File file) {
        try {
            return hostInodes.computeIfAbsent(getRealFile(file), key -> new Inode(++lastInode, key));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * @param path of the guest, for a file or a directory that is not on the host
     */
    public final Inode getInode(String path) {
        return memoryInodes.computeIfAbsent(path, key -> new Inode(++lastInode, null));
    }

    /**
     * @return the name itself also when it is a link
     */
    private static File getKey(File file) {
        try {
            return new File(getRealFile(file.getParentFile()), file.getName());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    private Inode getInodeOfName(File file) {
        return hostInodes.computeIfAbsent(getKey(file), key -> new Inode(++lastInode, key));
    }

    @Override
    protected void onCreated(File file) {
        hostInodes.remove(getKey(file)); // of one that the host deleted
        getInodeOfName(file).setCreated();
    }

    @Override
    protected void beforeDelete(File file) {
        Inode inode = hostInodes.remove(getKey(file));
        if (inode != null) {
            inode.setDeleted();
        }
    }

    @Override
    protected void onRenamed(File oldFile, File newFile) {
        File oldKey = getKey(oldFile), newKey = getKey(newFile);
        String oldPrefix = oldKey.getPath() + File.separator;
        Map<File, Inode> renamed = new HashMap<>();
        for (Iterator<Map.Entry<File, Inode>> iterator = hostInodes.entrySet().iterator(); iterator.hasNext(); ) {
            Map.Entry<File, Inode> entry = iterator.next();
            File key = entry.getKey();
            if (key.equals(oldKey)) {
                renamed.put(newKey, entry.getValue());
                iterator.remove();
            } else if (key.getPath().startsWith(oldPrefix)) {
                renamed.put(new File(newKey, key.getPath().substring(oldPrefix.length())), entry.getValue());
                iterator.remove();
            }
        }
        for (Map.Entry<File, Inode> entry : renamed.entrySet()) {
            entry.getValue().setFile(entry.getKey());
        }
        hostInodes.putAll(renamed);
    }

    @Override
    public int mkdir(String path, int mode) {
        int ret = super.mkdir(path, mode);
        if (ret == 0) {
            File dir = new File(rootDir, path);
            onCreated(dir);
            getInode(dir).create(mode);
        }
        return ret;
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
     * lstat of a symbolic link.
     * @param target what {@link #readLink(String)} has for the path
     */
    public final void statLink(String path, String target, StatStructure stat) {
        getInodeOfName(new File(rootDir, path)).stat(stat, IO.S_IFLNK, 1, target.getBytes(StandardCharsets.UTF_8).length);
    }

    @Override
    public FileResult<AndroidFileIO> open(String pathname, int oflags) {
        if ("/dev/tty".equals(pathname)) {
            return FileResult.success(new NullFileIO(pathname));
        }
        if ("/proc/self/maps".equals(pathname) || ("/proc/" + emulator.getPid() + "/maps").equals(pathname) ||
                ("/proc/self/task/" + emulator.getPid() + "/maps").equals(pathname)) {
            return FileResult.success(new MapsFileIO(emulator, oflags, pathname, emulator.getMemory().getLoadedModules()));
        }
        if ("/proc/self/auxv".equals(pathname) || ("/proc/" + emulator.getPid() + "/auxv").equals(pathname)) {
            return FileResult.success(new ByteArrayFileIO(oflags, pathname, ((AndroidElfLoader) emulator.getMemory()).getAuxv()));
        }
        String process = "/proc/" + emulator.getPid() + "/";
        String name = pathname.startsWith(process) ? "/proc/self/" + pathname.substring(process.length()) : pathname;
        AndroidFileIO file = new File(rootDir, pathname).exists() ? null : openProcess(name, oflags, pathname);
        return file == null ? super.open(pathname, oflags) : FileResult.success(file);
    }

    /**
     * @param name     the path with self in place of the id of the process
     * @param pathname the path that the guest has
     * @return null when it is none of the files of the process that are known here
     */
    private AndroidFileIO openProcess(String name, int oflags, String pathname) {
        final String tasks = "/proc/self/task/";
        final String comm = "/comm";
        if ("/proc/self/stat".equals(name)) {
            return new ByteArrayFileIO(oflags, pathname, getProcessStat().getBytes(StandardCharsets.UTF_8));
        }
        if ("/proc/self/comm".equals(name)) {
            return new ThreadNameFileIO(oflags, pathname, emulator, emulator.getPid());
        }
        if (name.startsWith(tasks) && name.endsWith(comm)) {
            int tid = Integer.parseInt(name.substring(tasks.length(), name.length() - comm.length()));
            if (tid == emulator.getPid() || emulator.getThreadDispatcher().getTask(tid) != null) {
                return new ThreadNameFileIO(oflags, pathname, emulator, tid);
            }
        }
        return null;
    }

    /** What the clock of the times in it has: the USER_HZ of Linux is 100 */
    private static final long NANOS_PER_TICK = 10000000L;

    /**
     * What is not known of the process is 0.
     */
    private String getProcessStat() {
        String name = ((AndroidSyscallHandler) emulator.getSyscallHandler()).getThreadName(emulator, emulator.getPid());
        ThreadDispatcher dispatcher = emulator.getThreadDispatcher();
        long[] fields = new long[53]; // counted from 1, of which the first three are no numbers here
        fields[4] = emulator.getPid(); // ppid, as getppid has it
        fields[5] = emulator.getPid(); // pgrp
        fields[8] = -1; // tpgid
        fields[14] = dispatcher.getRunNanos() / NANOS_PER_TICK; // utime
        fields[18] = 20; // priority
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
        return new SimpleFileIO(oflags, file, path);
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
