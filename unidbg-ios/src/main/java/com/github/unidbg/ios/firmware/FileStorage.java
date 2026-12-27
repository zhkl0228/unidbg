package com.github.unidbg.ios.firmware;

import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.StandardOpenOption;

final class FileStorage implements Storage {

    private final File file;
    private final FileChannel channel;
    private final long length;

    FileStorage(File file) throws IOException {
        this.file = file;
        this.channel = FileChannel.open(file.toPath(), StandardOpenOption.READ);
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

    @Override
    public void close() throws IOException {
        channel.close();
    }

    @Override
    public String toString() {
        return file.toString();
    }

}
