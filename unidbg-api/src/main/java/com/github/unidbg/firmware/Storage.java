package com.github.unidbg.firmware;

import java.io.Closeable;
import java.io.IOException;
import java.nio.ByteBuffer;

/**
 * Something large of which only parts are read: a file, or one on a server.
 */
public interface Storage extends Closeable {

    long getLength();

    /**
     * @return a buffer of its own with all of the bytes, which is big-endian as every new one
     */
    ByteBuffer read(long position, int length) throws IOException;

    /**
     * @return how many bytes have to be read for this part, which are less than it has when it is packed
     */
    default long getStoredSize(long position, int length) {
        return length;
    }

    /**
     * Gets everything up to there, when it is downloaded or unpacked to a file as far as it is read. The console shows how far that is.
     */
    default void prepare(long end) throws IOException {
    }

    @Override
    void close() throws IOException;

}
