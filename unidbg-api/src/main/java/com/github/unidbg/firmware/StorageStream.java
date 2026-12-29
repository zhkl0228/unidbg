package com.github.unidbg.firmware;

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;

/**
 * For what is read from the start to the end.
 */
public final class StorageStream extends InputStream {

    private static final int BLOCK_SIZE = 1 << 20;

    private final Storage storage;
    private long position; // of what follows the block
    private ByteBuffer block = ByteBuffer.allocate(0);

    /**
     * @param storage which is not closed with this
     */
    public StorageStream(Storage storage) {
        this.storage = storage;
    }

    /**
     * @return how much was read
     */
    public long getPosition() {
        return position - block.remaining();
    }

    private boolean isAtEnd() throws IOException {
        if (!block.hasRemaining() && position < storage.getLength()) {
            block = storage.read(position, (int) Math.min(BLOCK_SIZE, storage.getLength() - position));
            position += block.remaining();
        }
        return !block.hasRemaining();
    }

    @Override
    public int read() throws IOException {
        return isAtEnd() ? -1 : block.get() & 0xff;
    }

    @Override
    public int read(byte[] buffer, int offset, int length) throws IOException {
        if (isAtEnd()) {
            return -1;
        }
        int count = Math.min(length, block.remaining());
        block.get(buffer, offset, count);
        return count;
    }

}
