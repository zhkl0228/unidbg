package com.github.unidbg.linux.file;

import com.github.unidbg.file.linux.AndroidFileIO;

/**
 * A file that takes only so much until somebody reads it, so that a write may have to wait: a pipe or a connection.
 */
public interface LimitedFileIO extends AndroidFileIO {

    /**
     * @param dontWait true to write only what there is space for. Else this waits in Java for the space, or takes all of
     *                 it when only another thread of the guest could make some, as none runs meanwhile
     * @return the number of bytes written, or a negative errno, EAGAIN without any space
     */
    int write(byte[] data, boolean dontWait);

    /**
     * @return whether a write that found no space has something to tell now: there is space again, or it fails
     */
    boolean canWrite();

    /**
     * @param count how much the call wrote before it found the other end closed
     * @return whether the thread gets a SIGPIPE for it
     */
    boolean raisesSignal(int count);

    /**
     * @return how many milliseconds a write may wait, SO_SNDTIMEO of a socket, 0 for no limit.
     */
    default long getSendTimeout() {
        return 0;
    }

    /**
     * An epoll with EPOLLET reports that a file can be written again when this has grown.
     *
     * @return how often there was space again so far
     */
    long getTotalSpace();

}
