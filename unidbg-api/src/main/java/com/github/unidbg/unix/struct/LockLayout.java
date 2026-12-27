package com.github.unidbg.unix.struct;

import com.sun.jna.Pointer;

/**
 * Where a struct flock has its members, and the values of its l_type.
 */
public enum LockLayout {

    DARWIN(20, 22, 0, 8, 16, true, 1, 3),
    /**
     * That of 64-bit code, and the struct flock64 of 32-bit code.
     */
    LINUX(0, 2, 8, 16, 24, true, 0, 1),
    LINUX_32(0, 2, 4, 8, 12, false, 0, 1);

    public static final int F_UNLCK = 2;

    private final int type, whence, start, length, pid;
    private final boolean wide;
    private final int readLock, writeLock;

    LockLayout(int type, int whence, int start, int length, int pid, boolean wide, int readLock, int writeLock) {
        this.type = type;
        this.whence = whence;
        this.start = start;
        this.length = length;
        this.pid = pid;
        this.wide = wide;
        this.readLock = readLock;
        this.writeLock = writeLock;
    }

    private long getOffset(Pointer lock, int member) {
        return wide ? lock.getLong(member) : lock.getInt(member);
    }

    private void setOffset(Pointer lock, int member, long value) {
        if (wide) {
            lock.setLong(member, value);
        } else {
            lock.setInt(member, (int) value);
        }
    }

    public int getType(Pointer lock) {
        return lock.getShort(type);
    }

    public boolean isLock(int type) {
        return type == readLock || type == writeLock;
    }

    public boolean isExclusive(int type) {
        return type == writeLock;
    }

    public int getWhence(Pointer lock) {
        return lock.getShort(whence);
    }

    public long getStart(Pointer lock) {
        return getOffset(lock, start);
    }

    /**
     * @return 0 for all that follows
     */
    public long getLength(Pointer lock) {
        return getOffset(lock, length);
    }

    public int getPid(Pointer lock) {
        return lock.getInt(pid);
    }

    /**
     * Tells of the lock of somebody else.
     */
    public void setLock(Pointer lock, boolean exclusive, long start, long length, int pid) {
        lock.setShort(type, (short) (exclusive ? writeLock : readLock));
        lock.setShort(whence, (short) 0);
        setOffset(lock, this.start, start);
        setOffset(lock, this.length, length);
        lock.setInt(this.pid, pid);
    }

    /**
     * Tells that there is none.
     */
    public void setUnlocked(Pointer lock) {
        lock.setShort(type, (short) F_UNLCK);
    }

}
