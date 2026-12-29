package com.github.unidbg.firmware;

import java.nio.ByteBuffer;
import java.util.Arrays;

public final class MemoryStorage implements Storage {

    private final byte[] data;

    public MemoryStorage(byte[] data) {
        this.data = data;
    }

    @Override
    public long getLength() {
        return data.length;
    }

    @Override
    public ByteBuffer read(long position, int length) {
        return ByteBuffer.wrap(Arrays.copyOfRange(data, (int) position, (int) position + length));
    }

    @Override
    public void close() {
    }

    @Override
    public String toString() {
        return data.length + " bytes";
    }

}
