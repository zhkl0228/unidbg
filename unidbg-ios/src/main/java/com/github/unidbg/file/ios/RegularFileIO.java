package com.github.unidbg.file.ios;

/**
 * A file with a size and an offset. The kqueues that watch it are told of the calls that change it.
 */
public interface RegularFileIO extends DarwinFileIO {

    long getLength();

}
