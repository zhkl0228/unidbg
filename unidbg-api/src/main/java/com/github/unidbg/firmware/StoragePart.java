package com.github.unidbg.firmware;

import java.io.IOException;
import java.nio.ByteBuffer;

/**
 * A part of another one, which stays open when this one is closed.
 */
public final class StoragePart implements Storage {

    private final Storage storage;
    private final long offset;
    private final long length;

    public StoragePart(Storage storage, long offset, long length) {
        this.storage = storage;
        this.offset = offset;
        this.length = length;
    }

    @Override
    public long getLength() {
        return length;
    }

    @Override
    public ByteBuffer read(long position, int length) throws IOException {
        return storage.read(offset + position, length);
    }

    @Override
    public void prepare(long end) throws IOException {
        storage.prepare(offset + end);
    }

    @Override
    public void close() {
    }

    @Override
    public String toString() {
        return offset + " to " + (offset + length) + " of " + storage;
    }

}
