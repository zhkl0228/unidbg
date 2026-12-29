package com.github.unidbg.file;

import com.github.unidbg.arm.backend.Backend;
import com.sun.jna.Platform;

import java.io.Closeable;
import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.OpenOption;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;

/**
 * A file of the host that the guest has open, and may rename or delete meanwhile. Windows refuses both for a file that a
 * {@link RandomAccessFile} has open, but not for one of a {@link FileChannel}. Only Windows gets the channel, as an
 * interrupt of the thread closes it. A {@link MemoryFile} is not on the host at all.
 */
public abstract class OpenFile implements Closeable {

    /**
     * @param mode r, rw or rws as {@link RandomAccessFile} has them
     */
    public static OpenFile open(File file, String mode) throws IOException {
        return Platform.isWindows() ? new Channel(file, mode) : new RandomAccess(file, mode);
    }

    private final String name;

    private int users = 1;

    OpenFile(String name) {
        this.name = name;
    }

    /**
     * Gives the file to one more user. It is closed when each of them has called {@link #close()}.
     */
    public final OpenFile share() {
        users++;
        return this;
    }

    @Override
    public final void close() throws IOException {
        if (--users == 0) {
            closeFile();
        }
    }

    abstract void closeFile() throws IOException;

    /**
     * @return the number of bytes, or -1 at the end of the file
     */
    public abstract int read(byte[] buffer, int offset, int length) throws IOException;

    public abstract void write(byte[] buffer, int offset, int length) throws IOException;

    public abstract long getFilePointer() throws IOException;

    public abstract void seek(long position) throws IOException;

    public abstract long length() throws IOException;

    /**
     * Does not move the file pointer.
     */
    public abstract void setLength(long length) throws IOException;

    /**
     * Reads all of the bytes at a position, without moving the file pointer.
     */
    public final void readFully(byte[] buffer, int offset, int length, long position) throws IOException {
        for (int total = 0; total < length; ) {
            int read = read(buffer, offset + total, length - total, position + total);
            if (read == -1) {
                throw new EOFException("read " + total + " of " + length + " bytes of " + name);
            }
            total += read;
        }
    }

    /**
     * Does not move the file pointer.
     *
     * @return what the file has at a position, at most length bytes
     */
    public final byte[] read(long position, int length) throws IOException {
        byte[] data = new byte[(int) Math.max(0, Math.min(length, length() - position))];
        int total = 0;
        while (total < data.length) {
            // RandomAccessFile takes as much native memory as it is to read
            int read = read(data, total, Math.min(data.length - total, 0x10000), position + total);
            if (read == -1) {
                return Arrays.copyOf(data, total);
            }
            total += read;
        }
        return data;
    }

    /**
     * What {@link #read(byte[], int, int)} does, at a position and without moving the file pointer.
     */
    public final int read(byte[] buffer, int offset, int length, long position) throws IOException {
        long pointer = getFilePointer();
        try {
            seek(position);
            return read(buffer, offset, length);
        } finally {
            seek(pointer);
        }
    }

    /**
     * What {@link #write(byte[], int, int)} does, at a position and without moving the file pointer.
     */
    public final void write(byte[] buffer, int offset, int length, long position) throws IOException {
        long pointer = getFilePointer();
        try {
            seek(position);
            write(buffer, offset, length);
        } finally {
            seek(pointer);
        }
    }

    /**
     * @return whether the memory of the host has the content itself, which a mapping with MAP_SHARED gets then
     */
    public boolean isInMemory() {
        return false;
    }

    /**
     * Maps the content where the guest has nothing mapped, for as long as the file is open, of one that is in memory.
     */
    public void map(Backend backend, long address, long size, int perms, long offset) {
        throw new UnsupportedOperationException(name);
    }

    /**
     * @return what its name was when it was opened
     */
    @Override
    public final String toString() {
        return name;
    }

    private static final class RandomAccess extends OpenFile {
        private final RandomAccessFile file;

        RandomAccess(File file, String mode) throws IOException {
            super(file.toString());
            this.file = new RandomAccessFile(file, mode);
        }

        @Override
        public int read(byte[] buffer, int offset, int length) throws IOException {
            return file.read(buffer, offset, length);
        }

        @Override
        public void write(byte[] buffer, int offset, int length) throws IOException {
            file.write(buffer, offset, length);
        }

        @Override
        public long getFilePointer() throws IOException {
            return file.getFilePointer();
        }

        @Override
        public void seek(long position) throws IOException {
            file.seek(position);
        }

        @Override
        public long length() throws IOException {
            return file.length();
        }

        @Override
        public void setLength(long length) throws IOException {
            long position = file.getFilePointer();
            file.setLength(length);
            file.seek(position);
        }

        @Override
        void closeFile() throws IOException {
            file.close();
        }
    }

    /**
     * A thread that is interrupted already closes the channel with its next call, so the calls hide that from it. What is
     * left is an interrupt at the very moment of a call.
     */
    static final class Channel extends OpenFile {
        private interface Call {
            long run() throws IOException;
        }

        private final FileChannel channel;
        private long position;

        Channel(File file, String mode) throws IOException {
            super(file.toString());
            this.channel = FileChannel.open(file.toPath(), getOptions(mode));
        }

        private static OpenOption[] getOptions(String mode) {
            switch (mode) {
                case "r":
                    return new OpenOption[]{StandardOpenOption.READ};
                case "rw":
                    return new OpenOption[]{StandardOpenOption.READ, StandardOpenOption.WRITE, StandardOpenOption.CREATE};
                case "rws":
                    return new OpenOption[]{StandardOpenOption.READ, StandardOpenOption.WRITE, StandardOpenOption.CREATE, StandardOpenOption.SYNC};
                default:
                    throw new IllegalArgumentException("mode=" + mode);
            }
        }

        private static long call(Call call) throws IOException {
            boolean interrupted = Thread.interrupted();
            try {
                return call.run();
            } finally {
                if (interrupted) {
                    Thread.currentThread().interrupt();
                }
            }
        }

        private void writeAt(ByteBuffer data, long position) throws IOException {
            long start = position - data.position();
            while (data.hasRemaining()) {
                call(() -> channel.write(data, start + data.position()));
            }
        }

        @Override
        public int read(byte[] buffer, int offset, int length) throws IOException {
            int read = (int) call(() -> channel.read(ByteBuffer.wrap(buffer, offset, length), position));
            if (read > 0) {
                position += read;
            }
            return read;
        }

        @Override
        public void write(byte[] buffer, int offset, int length) throws IOException {
            writeAt(ByteBuffer.wrap(buffer, offset, length), position);
            position += length;
        }

        @Override
        public long getFilePointer() {
            return position;
        }

        @Override
        public void seek(long position) throws IOException {
            if (position < 0) {
                throw new IOException("Negative seek offset: " + position);
            }
            this.position = position;
        }

        @Override
        public long length() throws IOException {
            return call(channel::size);
        }

        @Override
        public void setLength(long length) throws IOException {
            if (length > length()) {
                writeAt(ByteBuffer.allocate(1), length - 1); // the bytes before it are 0 too
            } else {
                call(() -> channel.truncate(length).size());
            }
        }

        @Override
        void closeFile() throws IOException {
            channel.close();
        }
    }
}
