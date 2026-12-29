package com.github.unidbg.memory;

/**
 * The file that memory is mapped from, as the guest is told of it.
 */
public interface MappedFile {

    /**
     * @return the path that it has by now
     */
    String getPath();

    /**
     * @return st_dev of its stat
     */
    long getDevice();

    /**
     * @return st_ino of its stat
     */
    long getNumber();

    /**
     * @return whether a mapping with MAP_SHARED has the memory of the file, see {@link com.github.unidbg.file.MemoryFile}
     */
    default boolean isInMemory() {
        return false;
    }

}
