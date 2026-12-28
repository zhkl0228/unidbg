package com.github.unidbg.ios.firmware;

import java.io.Closeable;
import java.io.IOException;
import java.nio.ByteBuffer;

/**
 * Something large of which only parts are read: a file, or one on a server.
 */
interface Storage extends Closeable {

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

    @Override
    void close() throws IOException;

}
