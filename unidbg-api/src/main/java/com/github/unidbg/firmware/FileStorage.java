package com.github.unidbg.firmware;

import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.OpenOption;
import java.nio.file.StandardOpenOption;

public final class FileStorage implements Storage {

    private final File file;
    private final FileChannel channel;
    private long length;

    public FileStorage(File file) throws IOException {
        this(file, StandardOpenOption.READ);
    }

    FileStorage(File file, OpenOption... options) throws IOException {
        this.file = file;
        this.channel = FileChannel.open(file.toPath(), options);
        this.length = channel.size();
    }

    @Override
    public long getLength() {
        return length;
    }

    @Override
    public ByteBuffer read(long position, int length) throws IOException {
        ByteBuffer buffer = ByteBuffer.allocate(length);
        while (buffer.hasRemaining()) {
            if (channel.read(buffer, position + buffer.position()) == -1) {
                throw new EOFException("Read " + length + " bytes at " + position + " of " + file);
            }
        }
        buffer.flip();
        return buffer;
    }

    void append(byte[] data, int size) throws IOException {
        ByteBuffer buffer = ByteBuffer.wrap(data, 0, size);
        while (buffer.hasRemaining()) {
            length += channel.write(buffer, length);
        }
    }

    @Override
    public void close() throws IOException {
        channel.close();
    }

    @Override
    public String toString() {
        return file.toString();
    }

}
