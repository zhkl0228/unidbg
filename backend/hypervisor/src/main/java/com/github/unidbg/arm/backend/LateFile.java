package com.github.unidbg.arm.backend;

import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * The content of pages that the guest gets when somebody first uses them, by blocks.
 */
final class LateFile implements Closeable {

    /**
     * To leave the guest for each page of 16 KB takes longer than to read what nobody uses.
     */
    static final int BLOCK_SIZE = 0x10000;

    private final File file;
    private final RandomAccessFile content;
    private final long offset;
    private final long begin;
    private final long end;
    private final FileChanges changes;

    LateFile(File file, long offset, long address, long size, FileChanges changes) throws BackendException {
        if (offset < 0 || offset + size > file.length()) {
            throw new BackendException(file + " has 0x" + Long.toHexString(file.length()) + " bytes: offset=0x" + Long.toHexString(offset) + ", size=0x" + Long.toHexString(size));
        }
        this.file = file;
        this.offset = offset;
        this.begin = address;
        this.end = address + size;
        this.changes = changes;
        try {
            this.content = new RandomAccessFile(file, "r");
        } catch (IOException e) {
            throw new BackendException("open " + file, e);
        }
    }

    /**
     * @return the memory at these addresses, zero where the file is not mapped
     */
    byte[] read(long from, long to) {
        byte[] memory = new byte[(int) (to - from)];
        long first = Math.max(from, begin), last = Math.min(to, end);
        int position = (int) (first - from), length = (int) (last - first);
        try {
            content.seek(offset + first - begin);
            content.readFully(memory, position, length);
        } catch (IOException e) {
            throw new BackendException("read " + file + " at 0x" + Long.toHexString(offset + first - begin), e);
        }
        for (int page = 0; page < length; page += FileChanges.PAGE_SIZE) {
            long changed = first + page - begin;
            if (changes.isChanged(changed)) {
                changes.apply(changed, ByteBuffer.wrap(memory, position + page, FileChanges.PAGE_SIZE).slice().order(ByteOrder.LITTLE_ENDIAN));
            }
        }
        return memory;
    }

    @Override
    public void close() throws IOException {
        content.close();
    }

}
