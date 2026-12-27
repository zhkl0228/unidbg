package com.github.unidbg.unix.file;

import com.github.unidbg.file.BaseInode;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The locks on files. What an owner locks takes the place of its own locks there, and keeps the others out.
 */
public final class FileLocks {

    /**
     * On a range of bytes, which may go beyond the end of the file.
     */
    public static final class Lock {
        private final Object owner;
        private final boolean exclusive;
        private final long start;
        private final long end;

        /**
         * @param exclusive whether nobody else can have a lock there, else others can have one that is not exclusive
         * @param end       the last byte, Long.MAX_VALUE for all that follow
         */
        public Lock(Object owner, boolean exclusive, long start, long end) {
            this.owner = owner;
            this.exclusive = exclusive;
            this.start = start;
            this.end = end;
        }

        public Object getOwner() {
            return owner;
        }

        public boolean isExclusive() {
            return exclusive;
        }

        public long getStart() {
            return start;
        }

        /**
         * @return 0 for one that has no end
         */
        public long getLength() {
            return end == Long.MAX_VALUE ? 0 : end - start + 1;
        }

        private boolean overlaps(long start, long end) {
            return this.start <= end && start <= this.end;
        }

        private boolean touches(Lock other) {
            return end + 1 == other.start || other.end + 1 == start;
        }
    }

    private final Map<BaseInode, List<Lock>> locks = new HashMap<>();

    /**
     * @return a lock that does not let the other one be set, null without one
     */
    public Lock findConflict(BaseInode inode, Lock lock) {
        return locks.getOrDefault(inode, Collections.emptyList()).stream()
                .filter(other -> other.owner != lock.owner && (other.exclusive || lock.exclusive) && other.overlaps(lock.start, lock.end))
                .findFirst().orElse(null);
    }

    /**
     * Sets a lock that nobody is in the way of.
     */
    public void add(BaseInode inode, Lock lock) {
        remove(inode, lock.owner, lock.start, lock.end);
        List<Lock> list = locks.computeIfAbsent(inode, key -> new ArrayList<>());
        long start = lock.start, end = lock.end;
        for (Lock other : new ArrayList<>(list)) {
            if (other.owner == lock.owner && other.exclusive == lock.exclusive && other.touches(lock)) {
                list.remove(other);
                start = Math.min(start, other.start);
                end = Math.max(end, other.end);
            }
        }
        list.add(new Lock(lock.owner, lock.exclusive, start, end));
    }

    public void remove(BaseInode inode, Object owner, long start, long end) {
        List<Lock> list = locks.getOrDefault(inode, Collections.emptyList());
        for (Lock lock : new ArrayList<>(list)) {
            if (lock.owner != owner || !lock.overlaps(start, end)) {
                continue;
            }
            list.remove(lock);
            if (lock.start < start) {
                list.add(new Lock(owner, lock.exclusive, lock.start, start - 1));
            }
            if (lock.end > end) {
                list.add(new Lock(owner, lock.exclusive, end + 1, lock.end));
            }
        }
        if (list.isEmpty()) {
            locks.remove(inode);
        }
    }

    /**
     * Removes all that an owner has on a file.
     */
    public void remove(BaseInode inode, Object owner) {
        remove(inode, owner, 0, Long.MAX_VALUE);
    }

    /**
     * Removes all that an owner has.
     */
    public void remove(Object owner) {
        new ArrayList<>(locks.keySet()).forEach(inode -> remove(inode, owner));
    }

}
