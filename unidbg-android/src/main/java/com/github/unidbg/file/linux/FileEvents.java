package com.github.unidbg.file.linux;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * Tells those who watch files what the guest does with them, as inotify does.
 */
public final class FileEvents {

    public static final int IN_ACCESS = 1;
    public static final int IN_MODIFY = 2;
    public static final int IN_ATTRIB = 4;
    public static final int IN_CLOSE_WRITE = 8;
    public static final int IN_CLOSE_NOWRITE = 0x10;
    public static final int IN_OPEN = 0x20;
    private static final int IN_MOVED_FROM = 0x40;
    private static final int IN_MOVED_TO = 0x80;
    public static final int IN_CREATE = 0x100;
    private static final int IN_DELETE = 0x200;
    public static final int IN_DELETE_SELF = 0x400;
    private static final int IN_MOVE_SELF = 0x800;
    /**
     * With an event of a file for its directory, where it has no name any more.
     */
    public static final int IN_EXCL_UNLINK = 0x4000000;
    private static final int IN_ISDIR = 0x40000000;

    public interface Watcher {
        /**
         * @param event with IN_ISDIR when it is about a directory
         * @param cookie the same for both events of a file that gets another name, else 0
         * @param name  of what is in the directory that is watched, null when the event is about what is watched itself
         */
        void onEvent(int event, int cookie, String name);
    }

    private final Function<File, Inode> finder;
    private final Map<Inode, List<Watcher>> watchers = new IdentityHashMap<>();
    private Predicate<Inode> openFiles;
    private int lastCookie;

    /**
     * @param finder gives the inode of a file on the host, null when the guest has not asked about it
     */
    FileEvents(Function<File, Inode> finder) {
        this.finder = finder;
    }

    /**
     * @param openFiles whether the guest has a file open, which is there without a name as long
     */
    public void setOpenFiles(Predicate<Inode> openFiles) {
        this.openFiles = openFiles;
    }

    public void add(Inode inode, Watcher watcher) {
        watchers.computeIfAbsent(inode, key -> new ArrayList<>()).add(watcher);
    }

    public void remove(Inode inode, Watcher watcher) {
        List<Watcher> list = watchers.get(inode);
        list.remove(watcher);
        if (list.isEmpty()) {
            watchers.remove(inode);
        }
    }

    boolean isUsed() {
        return !watchers.isEmpty();
    }

    /**
     * Tells of what the guest does with a file that is there. One with several names has the event with the first of them.
     */
    public void post(Inode inode, int event) {
        if (!isUsed()) {
            return;
        }
        File file = inode.getPlace();
        int kind = file != null && file.isDirectory() ? event | IN_ISDIR : event;
        if (file != null) { // else it is in memory, and nobody is told by its directory
            postToDirectory(file, inode.getLinks() == 0 ? kind | IN_EXCL_UNLINK : kind, 0);
        }
        send(inode, kind, 0, null);
    }

    /**
     * @param file as {@link LinuxFileSystem} knows it
     */
    private void postToDirectory(File file, int event, int cookie) {
        send(finder.apply(file.getParentFile()), event, cookie, file.getName());
    }

    private void send(Inode inode, int event, int cookie, String name) {
        for (Watcher watcher : new ArrayList<>(watchers.getOrDefault(inode, Collections.emptyList()))) {
            watcher.onEvent(event, cookie, name);
        }
    }

    private static int withType(int event, boolean directory) {
        return directory ? event | IN_ISDIR : event;
    }

    void onCreated(File file, boolean directory) {
        postToDirectory(file, withType(IN_CREATE, directory), 0);
    }

    /**
     * @param inode of the file, which has one more name
     */
    void onLinked(Inode inode, File link) {
        send(inode, IN_ATTRIB, 0, null);
        onCreated(link, false);
    }

    /**
     * @param inode null when the guest has not asked about it
     */
    void onDeleted(File file, Inode inode, boolean directory) {
        if (!directory) {
            send(inode, IN_ATTRIB, 0, null); // the number of its names
        }
        checkDeleted(inode);
        postToDirectory(file, withType(IN_DELETE, directory), 0);
    }

    /**
     * Tells that a file is gone, which it is when it has no name and is not open.
     */
    public void checkDeleted(Inode inode) {
        if (inode != null && inode.getLinks() == 0 && !openFiles.test(inode)) {
            send(inode, IN_DELETE_SELF, 0, null);
        }
    }

    /**
     * @param target of the file that had the new name, null when there was none or the guest has not asked about it
     */
    void onRenamed(File oldFile, File newFile, Inode target, boolean directory) {
        int cookie = ++lastCookie;
        postToDirectory(oldFile, withType(IN_MOVED_FROM, directory), cookie);
        postToDirectory(newFile, withType(IN_MOVED_TO, directory), cookie);
        send(target, IN_ATTRIB, 0, null);
        send(finder.apply(newFile), IN_MOVE_SELF, 0, null);
        checkDeleted(target);
    }

}
