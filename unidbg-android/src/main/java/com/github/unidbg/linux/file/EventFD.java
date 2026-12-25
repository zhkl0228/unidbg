package com.github.unidbg.linux.file;

import com.github.unidbg.arm.backend.Backend;
import com.github.unidbg.file.NewFileIO;
import com.github.unidbg.file.linux.BaseAndroidFileIO;
import com.github.unidbg.file.linux.IOConstants;
import com.github.unidbg.unix.UnixEmulator;
import com.sun.jna.Pointer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public class EventFD extends BaseAndroidFileIO implements NewFileIO {

    private static final Logger log = LoggerFactory.getLogger(EventFD.class);

    private static final int COUNTER_SIZE = 8;

    private final boolean semaphore;
    private long counter;

    public EventFD(int initval, boolean semaphore, boolean nonblock) {
        super(nonblock ? IOConstants.O_RDWR | IOConstants.O_NONBLOCK : IOConstants.O_RDWR);
        this.counter = initval & 0xffffffffL;
        this.semaphore = semaphore;
    }

    @Override
    public int read(Backend backend, Pointer buffer, int count) {
        if (count < COUNTER_SIZE) {
            return -UnixEmulator.EINVAL;
        }
        if (counter == 0) {
            if ((oflags & IOConstants.O_NONBLOCK) != 0) {
                return -UnixEmulator.EAGAIN;
            } else {
                throw new UnsupportedOperationException("The guest waits for a counter that is 0, and no other thread of it runs meanwhile that could add to it");
            }
        }
        if (semaphore) {
            buffer.setLong(0, 1);
            counter--;
        } else {
            buffer.setLong(0, counter);
            counter = 0;
        }
        return COUNTER_SIZE;
    }

    @Override
    public boolean canRead() {
        return counter > 0;
    }

    private long totalWrites;

    @Override
    public long getTotalInput() {
        return totalWrites;
    }

    @Override
    public int write(byte[] data) {
        if (data.length < COUNTER_SIZE) {
            return -UnixEmulator.EINVAL;
        }

        ByteBuffer buffer = ByteBuffer.wrap(data);
        buffer.order(ByteOrder.LITTLE_ENDIAN);
        long cnt = buffer.getLong();
        counter += cnt;
        totalWrites++;
        log.debug("write cnt={}, counter={}", cnt, counter);
        return COUNTER_SIZE;
    }

    @Override
    public void close() {
    }

    @Override
    public String getPath() {
        return "anon_inode:[eventfd]";
    }

}
