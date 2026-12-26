package com.github.unidbg.ios.kevent;

import com.github.unidbg.file.ios.DarwinFileIO;

/**
 * A file that a kqueue can watch with EVFILT_READ and EVFILT_WRITE.
 */
public interface KEventSource extends DarwinFileIO {

    /**
     * For a file that poll tells has input, but neither its end nor an error.
     *
     * @param lowWaterMark how much there should be. What is more than the file can hold counts as that.
     * @return whether there is as much
     */
    boolean hasInput(long lowWaterMark);

    /**
     * For a file that poll tells has space, but neither its end nor an error.
     *
     * @param lowWaterMark how much there should be. What is more than the file can hold counts as that.
     * @return whether there is as much
     */
    boolean hasSpace(long lowWaterMark);

    /**
     * @return how much there is to read, the number of connections for a socket that listens
     */
    long getInputSize();

    /**
     * @return how much a write takes at once
     */
    long getOutputSpace();

    /**
     * @return the errno of {@link com.github.unidbg.unix.UnixEmulator} that the file ended with and that the guest has not
     * got yet, else 0
     */
    int getPendingError();

    /**
     * With EV_CLEAR the kqueue tells of input again once this has changed.
     */
    long getTotalInput();

    /**
     * With EV_CLEAR the kqueue tells of space again once this has changed.
     */
    long getTotalSpace();

}
