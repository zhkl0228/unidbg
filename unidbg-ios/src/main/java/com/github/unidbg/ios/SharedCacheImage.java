package com.github.unidbg.ios;

import com.github.unidbg.Emulator;
import com.github.unidbg.spi.LibraryFile;
import org.apache.commons.io.FilenameUtils;

import java.nio.ByteBuffer;

/**
 * A library in the dyld shared cache.
 */
final class SharedCacheImage implements LibraryFile {

    final DyldSharedCache cache;
    private final String path;
    /** Of its header. */
    final long address;
    /** Of the path in the cache, which dyld gives to programs. */
    final long pathAddress;

    SharedCacheImage(DyldSharedCache cache, String path, long pathAddress, long address) {
        this.cache = cache;
        this.path = path;
        this.pathAddress = pathAddress;
        this.address = address;
    }

    @Override
    public String getName() {
        return FilenameUtils.getName(path);
    }

    @Override
    public String getMapRegionName() {
        return path;
    }

    @Override
    public LibraryFile resolveLibrary(Emulator<?> emulator, String soName) {
        return cache.getImage(soName);
    }

    @Override
    public ByteBuffer mapBuffer() {
        return cache.getBuffer(address);
    }

    @Override
    public String getPath() {
        return path;
    }

    @Override
    public long getFileSize() {
        throw new UnsupportedOperationException(path);
    }

}
