package com.github.unidbg.file;

import com.github.unidbg.Emulator;

public interface NewFileIO extends FileIO {

    int POLLIN = 0x1;
    int POLLOUT = 0x4;
    int POLLERR = 0x8;
    int POLLHUP = 0x10;
    int POLLNVAL = 0x20;

    boolean canRead();

    default boolean isSocket() {
        return false;
    }

    /**
     * @return what a poll reports of this file now, whatever it was asked for.
     */
    default int getPollEvents() {
        return canRead() ? POLLIN | POLLOUT : POLLOUT;
    }

    /**
     * @return how many milliseconds a read may wait, SO_RCVTIMEO of a socket, 0 for no limit.
     */
    default long getReceiveTimeout() {
        return 0;
    }

    /**
     * @return the port of the guest that a TCP connection came in on, 0 for any other file
     */
    default int getAcceptedPort() {
        return 0;
    }

    /**
     * The guest opened the file and has a descriptor of it from now on, which it does not get for a stat or an access.
     */
    default void onOpen(Emulator<?> emulator) {
    }

    /**
     * @return what chmod, chown and utimes change, null for a file that does not have it
     */
    default BaseInode getInode(Emulator<?> emulator) {
        return null;
    }

}
