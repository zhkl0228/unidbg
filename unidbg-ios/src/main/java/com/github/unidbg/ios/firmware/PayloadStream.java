package com.github.unidbg.ios.firmware;

import org.tukaani.xz.XZInputStream;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;

/**
 * What a payload has unpacked: "pbzx" with the size of a chunk, and then the chunks, each with its size unpacked and packed.
 */
final class PayloadStream extends InputStream {

    private static final int MAGIC = 0x70627a78; // pbzx

    private final DataInputStream packed;
    private byte[] chunk = new byte[0];
    private int position;

    /**
     * @param packed which is not closed with this
     */
    PayloadStream(InputStream packed) throws IOException {
        this.packed = new DataInputStream(packed);
        int magic = this.packed.readInt();
        if (magic != MAGIC) {
            throw new IOException("Not a payload: 0x" + Integer.toHexString(magic));
        }
        this.packed.readLong(); // the size of a chunk, other than of the last one
    }

    /**
     * @return whether there is one
     */
    static boolean readHeader(DataInputStream in, byte[] header) throws IOException {
        int first = in.read();
        if (first == -1) {
            return false;
        }
        header[0] = (byte) first;
        in.readFully(header, 1, header.length - 1);
        return true;
    }

    private boolean isAtEnd() throws IOException {
        if (position < chunk.length) {
            return false;
        }
        byte[] header = new byte[16];
        if (!readHeader(packed, header)) {
            return true;
        }
        ByteBuffer sizes = ByteBuffer.wrap(header);
        chunk = new byte[(int) sizes.getLong()];
        position = 0;
        byte[] data = new byte[(int) sizes.getLong()];
        packed.readFully(data);
        try (DataInputStream in = new DataInputStream(new XZInputStream(new ByteArrayInputStream(data)))) {
            in.readFully(chunk);
        }
        return false;
    }

    @Override
    public int read() throws IOException {
        return isAtEnd() ? -1 : chunk[position++] & 0xff;
    }

    @Override
    public int read(byte[] buffer, int offset, int length) throws IOException {
        if (isAtEnd()) {
            return -1;
        }
        int count = Math.min(length, chunk.length - position);
        System.arraycopy(chunk, position, buffer, offset, count);
        position += count;
        return count;
    }

    @Override
    public long skip(long size) throws IOException {
        if (isAtEnd()) {
            return 0;
        }
        int count = (int) Math.min(size, chunk.length - position);
        position += count;
        return count;
    }

}
