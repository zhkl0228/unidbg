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

    @Override
    void close() throws IOException;

}
