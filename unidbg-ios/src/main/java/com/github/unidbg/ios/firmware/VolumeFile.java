package com.github.unidbg.ios.firmware;

import java.io.IOException;
import java.io.OutputStream;
import java.util.List;

/**
 * A file, directory or symbolic link of a {@link Volume}.
 */
interface VolumeFile {

    boolean isDirectory();

    boolean isLink();

    /**
     * @return whether it is a program
     */
    boolean isExecutable();

    /**
     * @return whether the file system has packed it, so that it can only be read from its start
     */
    boolean isCompressed();

    /**
     * @return the names of what is in this directory
     */
    List<String> list() throws IOException;

    /**
     * @return the one in this directory, null without it
     */
    VolumeFile getEntry(String name) throws IOException;

    /**
     * @return where the link goes
     */
    String readLink() throws IOException;

    long getSize() throws IOException;

    /**
     * Has the image know that the file will be read.
     *
     * @param from see {@link #write}
     * @return where its content is in the volume, as files should be read in that order
     */
    long plan(long from) throws IOException;

    /**
     * @param from   where to start in it, which is 0 for a compressed file
     * @param onRead is called now and then meanwhile
     */
    void write(long from, OutputStream out, Runnable onRead) throws IOException;

}
