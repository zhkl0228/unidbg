package com.github.unidbg.ios.firmware;

import java.io.IOException;
import java.nio.ByteBuffer;

/**
 * A part of another one, which stays open when this one is closed.
 */
final class StoragePart implements Storage {

    private final Storage storage;
    private final long offset;
    private final long length;

    StoragePart(Storage storage, long offset, long length) {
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
    public void close() {
    }

    @Override
    public String toString() {
        return offset + " to " + (offset + length) + " of " + storage;
    }

}
