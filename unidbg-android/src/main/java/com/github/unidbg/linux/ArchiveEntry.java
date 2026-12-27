package com.github.unidbg.linux;

import com.sun.jna.Memory;
import com.sun.jna.Pointer;

import java.nio.charset.StandardCharsets;

/**
 * An entry of a ZIP file such as an APK: java.util.zip does not tell where its content is.
 */
final class ArchiveEntry {

    interface Reader {
        /**
         * @return how much it has read, not more than 0 at the end of the file
         */
        int read(Pointer buffer, int size, long offset);
    }

    private static final int END_SIGNATURE = 0x6054b50, ENTRY_SIGNATURE = 0x2014b50;
    private static final int END_SIZE = 22, ENTRY_SIZE = 46, LOCAL_HEADER_SIZE = 30;
    private static final int MAX_COMMENT_SIZE = 0xffff;
    private static final int STORED = 0;

    /**
     * @return null when the file is no archive, or has no entry with the name
     */
    static ArchiveEntry find(Reader reader, long fileSize, String name) {
        int tailSize = (int) Math.min(fileSize, END_SIZE + MAX_COMMENT_SIZE);
        if (tailSize < END_SIZE) {
            return null;
        }
        Memory tail = read(reader, fileSize - tailSize, tailSize);
        int end = tailSize - END_SIZE;
        while (end >= 0 && tail.getInt(end) != END_SIGNATURE) {
            end--;
        }
        if (end < 0) {
            return null;
        }
        Memory directory = read(reader, tail.getInt(end + 16) & 0xffffffffL, tail.getInt(end + 12));
        for (int i = 0, pos = 0; i < getShort(tail, end + 10); i++) {
            if (directory.getInt(pos) != ENTRY_SIGNATURE) {
                throw new IllegalStateException("No entry at " + pos + " of the directory: " + Integer.toHexString(directory.getInt(pos)));
            }
            int nameSize = getShort(directory, pos + 28);
            if (name.equals(new String(directory.getByteArray(pos + ENTRY_SIZE, nameSize), StandardCharsets.UTF_8))) {
                long header = directory.getInt(pos + 42) & 0xffffffffL;
                Memory localHeader = read(reader, header, LOCAL_HEADER_SIZE);
                long offset = header + LOCAL_HEADER_SIZE + getShort(localHeader, 26) + getShort(localHeader, 28);
                return new ArchiveEntry(reader, getShort(directory, pos + 10), offset, directory.getInt(pos + 24));
            }
            pos += ENTRY_SIZE + nameSize + getShort(directory, pos + 30) + getShort(directory, pos + 32);
        }
        return null;
    }

    private static Memory read(Reader reader, long offset, int size) {
        Memory memory = new Memory(size);
        for (int done = 0, count; done < size; done += count) {
            count = reader.read(memory.share(done), size - done, offset + done);
            if (count <= 0) {
                throw new IllegalStateException("The archive ends at " + (offset + done) + ", " + (size - done) + " bytes before it should");
            }
        }
        return memory;
    }

    private static int getShort(Memory memory, long offset) {
        return memory.getShort(offset) & 0xffff;
    }

    private final Reader reader;
    private final int method;
    private final long offset;
    private final int size;

    private ArchiveEntry(Reader reader, int method, long offset, int size) {
        this.reader = reader;
        this.method = method;
        this.offset = offset;
        this.size = size;
    }

    boolean isStored() {
        return method == STORED;
    }

    long getOffset() {
        return offset;
    }

    byte[] read() {
        return read(reader, offset, size).getByteArray(0, size);
    }

}
