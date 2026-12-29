package com.github.unidbg.arm.backend;

import java.nio.ByteBuffer;

/**
 * Where memory that has the content of a file is to differ from it, see
 * {@link Backend#mem_map_file(long, long, int, java.io.File, long, FileChanges)}. A backend may ask when somebody first uses the
 * memory, and never for what nobody uses.
 */
public interface FileChanges {

    /**
     * The offsets and the sizes that a backend asks for are multiples of it.
     */
    int PAGE_SIZE = 0x4000;

    FileChanges NONE = new FileChanges() {
        @Override
        public boolean isChanged(long offset) {
            return false;
        }
        @Override
        public void apply(long offset, ByteBuffer content) {
        }
    };

    /**
     * @param offset of a page in the memory
     */
    boolean isChanged(long offset);

    /**
     * @param offset  of the pages in the memory
     * @param content of the file there, from 0 to the capacity, little endian, which gets what the memory is to have
     */
    void apply(long offset, ByteBuffer content);

}
