package com.github.unidbg.firmware;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.StandardOpenOption;

/**
 * What is read from the start to the end, and goes to a file on the way: with that a download goes on after an interruption.
 */
public final class DownloadedStorage implements Storage {

    private static final int BLOCK_SIZE = 1 << 20;

    private final Storage remote;
    private final FileStorage local;

    /**
     * @param remote which is not closed with this
     */
    public DownloadedStorage(Storage remote, File file) throws IOException {
        this.remote = remote;
        this.local = new FileStorage(file, StandardOpenOption.CREATE, StandardOpenOption.READ, StandardOpenOption.WRITE);
    }

    @Override
    public long getLength() {
        return remote.getLength();
    }

    private void download(long end) throws IOException {
        byte[] block = remote.read(local.getLength(), (int) Math.min(BLOCK_SIZE, end - local.getLength())).array();
        local.append(block, block.length);
    }

    @Override
    public ByteBuffer read(long position, int length) throws IOException {
        while (local.getLength() < position + length) {
            download(position + length);
        }
        return local.read(position, length);
    }

    @Override
    public void prepare(long end) throws IOException {
        long start = local.getLength();
        if (start >= end) {
            return;
        }
        Progress progress = new Progress("Downloading", end - start);
        while (local.getLength() < end) {
            download(end);
            progress.show(local.getLength() - start);
        }
        progress.finish(Progress.toMegabytes(end) + " are downloaded");
    }

    @Override
    public void close() throws IOException {
        local.close();
    }

    @Override
    public String toString() {
        return local + " with " + remote;
    }

}
