package com.github.unidbg.linux.file;

import com.github.unidbg.file.linux.AndroidFileIO;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.unix.UnixEmulator;
import com.github.unidbg.unix.file.LimitedFileIO;
import com.sun.jna.Pointer;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * The files an epoll watches. Which of them are ready is asked for when the guest waits.
 */
public class EpollFD extends BaseAndroidFileIO {

    private static final int EPOLL_CTL_ADD = 1;
    private static final int EPOLL_CTL_DEL = 2;
    private static final int EPOLL_CTL_MOD = 3;

    private static final int EPOLLPRI = 0x2;
    private static final int EPOLLONESHOT = 1 << 30;
    private static final int EPOLLET = 1 << 31;
    private static final int KNOWN_EVENTS = POLLIN | EPOLLPRI | POLLOUT | POLLERR | POLLHUP | POLLRDHUP | EPOLLONESHOT | EPOLLET;

    private static final int EVENT_SIZE = 16; // the events, and the 8 bytes of data aligned

    private static class Item {
        final AndroidFileIO file;
        private int events;
        private long data;
        private int reportedEvents; // for EPOLLET
        private long reportedInput;
        private long reportedSpace;

        Item(AndroidFileIO file) {
            this.file = file;
        }

        void set(Pointer event) {
            int events = event.getInt(0);
            if ((events & ~KNOWN_EVENTS) != 0) {
                throw new UnsupportedOperationException("epoll events=0x" + Integer.toHexString(events) + ", file=" + file);
            }
            this.events = events | POLLERR | POLLHUP;
            this.data = event.getLong(8);
            this.reportedEvents = 0;
            this.reportedInput = isEdgeTriggered() ? file.getTotalInput() : 0;
            this.reportedSpace = getTotalSpace();
        }

        private boolean isEdgeTriggered() {
            return (events & EPOLLET) != 0;
        }

        private long getTotalSpace() {
            return file instanceof LimitedFileIO ? ((LimitedFileIO) file).getTotalSpace() : 0;
        }

        /**
         * With EPOLLET only after something happened to the file since it was reported.
         */
        int getReadyEvents() {
            int ready = file.getPollEvents() & events;
            if (isEdgeTriggered() && (ready & ~reportedEvents) == 0 &&
                    ((events & POLLIN) == 0 || file.getTotalInput() == reportedInput) &&
                    ((events & POLLOUT) == 0 || getTotalSpace() == reportedSpace)) {
                return 0;
            }
            return ready;
        }

        void report(int ready, Pointer event) {
            event.setInt(0, ready);
            event.setLong(8, data);
            if (isEdgeTriggered()) {
                reportedEvents = ready;
                reportedInput = file.getTotalInput();
                reportedSpace = getTotalSpace();
            }
            if ((events & EPOLLONESHOT) != 0) {
                events = 0; // until EPOLL_CTL_MOD
            }
        }
    }

    private final Map<Integer, AndroidFileIO> files;
    private final Map<Integer, Item> items = new LinkedHashMap<>();

    /**
     * @param files the open files of the process: one that is closed is no longer watched
     */
    public EpollFD(Map<Integer, AndroidFileIO> files) {
        super(IOConstants.O_RDWR);
        this.files = files;
    }

    private void removeClosed() {
        items.entrySet().removeIf(entry -> files.get(entry.getKey()) != entry.getValue().file);
    }

    /**
     * @return 0 or the negative errno
     */
    public int control(int op, int fd, Pointer event) {
        removeClosed();
        AndroidFileIO file = files.get(fd);
        Item item = items.get(fd);
        switch (op) {
            case EPOLL_CTL_ADD:
                if (item != null) {
                    return -UnixEmulator.EEXIST;
                }
                item = new Item(file);
                item.set(event);
                items.put(fd, item);
                return 0;
            case EPOLL_CTL_DEL:
                return items.remove(fd) == null ? -UnixEmulator.ENOENT : 0;
            case EPOLL_CTL_MOD:
                if (item == null) {
                    return -UnixEmulator.ENOENT;
                }
                item.set(event);
                return 0;
            default:
                throw new UnsupportedOperationException("epoll_ctl op=" + op + ", fd=" + fd + ", file=" + file);
        }
    }

    /**
     * @return whether a file is ready.
     */
    @Override
    public boolean canRead() {
        removeClosed();
        return items.values().stream().anyMatch(item -> item.getReadyEvents() != 0);
    }

    @Override
    public int getPollEvents() {
        return canRead() ? POLLIN : 0;
    }

    /**
     * @return the number of events written.
     */
    public int getEvents(Pointer events, int maxEvents) {
        removeClosed();
        int count = 0;
        for (Map.Entry<Integer, Item> entry : new ArrayList<>(items.entrySet())) {
            int ready = count == maxEvents ? 0 : entry.getValue().getReadyEvents();
            if (ready != 0) {
                entry.getValue().report(ready, events.share((long) count++ * EVENT_SIZE));
                items.remove(entry.getKey()); // to the end: each has its turn when there are more than maxEvents
                items.put(entry.getKey(), entry.getValue());
            }
        }
        return count;
    }

    @Override
    public void close() {
    }

    @Override
    public String toString() {
        return "Epoll: " + items.keySet();
    }

    @Override
    public String getPath() {
        return "anon_inode:[eventpoll]";
    }

}
