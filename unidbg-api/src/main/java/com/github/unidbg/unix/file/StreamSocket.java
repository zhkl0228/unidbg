package com.github.unidbg.unix.file;

/**
 * A socket for connections, which has more to wait for than data.
 */
public interface StreamSocket extends LimitedFileIO {

    boolean isConnecting();

    /**
     * Waits in Java until the connection is there or has failed, at most for the time of SO_SNDTIMEO.
     *
     * @return false when the time is up
     */
    boolean waitForConnection();

    /**
     * @return 0 when the connection that was started is there, or the negative errno of why it is not
     */
    int getConnectResult();

    /**
     * @return whether an accept has something to give at once: a connection or an error.
     */
    boolean canAccept();

}
