package com.github.unidbg.linux.file;

import com.github.unidbg.arm.ARM;
import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.FileEvents;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.file.linux.Inode;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.HashMap;
import java.util.Map;

/**
 * What inotify_init makes: the events of the files that it watches wait in it.
 */
public final class InotifyFD extends BaseAndroidFileIO {

    private static final int IN_ALL_EVENTS = 0xfff;
    private static final int IN_Q_OVERFLOW = 0x4000;
    private static final int IN_IGNORED = 0x8000;
    private static final int IN_ONESHOT = 0x80000000;

    /**
     * A struct inotify_event without the name, up to a multiple of which the name has zeros after it.
     */
    private static final int HEADER_SIZE = 16;
    private static final int MAX_EVENTS = 16384; // as /proc/sys/fs/inotify/max_queued_events has it

    private final class Watch implements FileEvents.Watcher {
        private final int number;
        private final Inode inode;
        private int mask;

        private Watch(int number, Inode inode, int mask) {
            this.number = number;
            this.inode = inode;
            this.mask = mask;
        }

        @Override
        public void onEvent(int event, int cookie, String name) {
            if ((event & mask & FileEvents.IN_EXCL_UNLINK) != 0) {
                return;
            }
            boolean wanted = (event & mask & IN_ALL_EVENTS) != 0;
            if (wanted) {
                queue(number, event & ~FileEvents.IN_EXCL_UNLINK, cookie, name);
            }
            if (wanted && (mask & IN_ONESHOT) != 0 || (event & FileEvents.IN_DELETE_SELF) != 0) {
                removeWatch(number);
            }
        }
    }

    private final FileEvents events;
    private final Map<Integer, Watch> watches = new HashMap<>();
    private int lastWatch;
    private final Deque<byte[]> queue = new ArrayDeque<>();
    private long totalEvents;

    /**
     * @param flags O_NONBLOCK or 0
     */
    public InotifyFD(FileEvents events, int flags) {
        super(flags);
        this.events = events;
    }

    /**
     * @return the number of the one for the file, 0 when it has none
     */
    public int findWatch(Inode inode) {
        for (Watch watch : watches.values()) {
            if (watch.inode == inode) {
                return watch.number;
            }
        }
        return 0;
    }

    public int addWatch(Inode inode, int mask) {
        Watch watch = new Watch(++lastWatch, inode, mask);
        watches.put(watch.number, watch);
        events.add(inode, watch);
        return watch.number;
    }

    /**
     * @param add whether it keeps those that it has
     */
    public void changeWatch(int number, int mask, boolean add) {
        Watch watch = watches.get(number);
        watch.mask = add ? watch.mask | mask : mask;
    }

    /**
     * @return whether there was one with the number
     */
    public boolean removeWatch(int number) {
        Watch watch = watches.remove(number);
        if (watch == null) {
            return false;
        }
        events.remove(watch.inode, watch);
        queue(number, IN_IGNORED, 0, null);
        return true;
    }

    private void queue(int number, int event, int cookie, String name) {
        byte[] bytes = name == null ? new byte[0] : name.getBytes(StandardCharsets.UTF_8);
        int length = name == null ? 0 : (int) ARM.alignSize(bytes.length + 1, HEADER_SIZE);
        ByteBuffer buffer = ByteBuffer.allocate(HEADER_SIZE + length).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(number).putInt(event).putInt(cookie).putInt(length).put(bytes);
        byte[] last = queue.peekLast();
        if (last != null && isSame(last, buffer.array())) {
            return;
        }
        if (queue.size() == MAX_EVENTS - 1) {
            buffer = ByteBuffer.allocate(HEADER_SIZE).order(ByteOrder.LITTLE_ENDIAN).putInt(-1).putInt(IN_Q_OVERFLOW);
        }
        if (queue.size() < MAX_EVENTS) {
            queue.add(buffer.array());
            totalEvents++;
        }
    }

    /**
     * An event that is like the last one, but for the cookie, is not told again.
     */
    private static boolean isSame(byte[] event, byte[] other) {
        final int cookieOffset = 8;
        byte[] copy = other.clone();
        System.arraycopy(event, cookieOffset, copy, cookieOffset, Integer.BYTES);
        return Arrays.equals(event, copy);
    }

    @Override
    public boolean canRead() {
        return !queue.isEmpty();
    }

    @Override
    public int getPollEvents() {
        return canRead() ? POLLIN : 0;
    }

    @Override
    public long getTotalInput() {
        return totalEvents;
    }

    @Override
    protected int available() {
        return queue.stream().mapToInt(event -> event.length).sum();
    }

    /**
     * Gives as many whole events as there is room for.
     */
    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        int size = 0;
        while (!queue.isEmpty() && size + queue.element().length <= count) {
            byte[] event = queue.remove();
            buffer.write(size, event, 0, event.length);
            size += event.length;
        }
        if (size > 0) {
            return size;
        }
        if (canRead()) {
            return -UnixEmulator.EINVAL;
        }
        if ((oflags & IOConstants.O_NONBLOCK) != 0) {
            return -UnixEmulator.EAGAIN;
        }
        throw new UnsupportedOperationException("The guest waits for an event of a file, and no other thread of it runs meanwhile that could use the file");
    }

    @Override
    public void close() {
        for (Watch watch : new ArrayList<>(watches.values())) {
            events.remove(watch.inode, watch);
        }
        watches.clear();
    }

    @Override
    public String getPath() {
        return "anon_inode:inotify";
    }

    @Override
    public String toString() {
        return getPath();
    }

}
