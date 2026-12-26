package com.github.unidbg.ios.mach;

/**
 * What answers the messages to a port outside of the process.
 */
public interface MachService {

    /**
     * @param request the rights that came with it stay with the service
     * @return the reply, null when there is none to it
     */
    MachMessage handle(MachMessage request);

    /**
     * The process has no right to the port any more.
     */
    default void close() {
    }

}
