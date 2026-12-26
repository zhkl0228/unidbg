package com.github.unidbg.ios.file;

import com.github.unidbg.ios.DarwinSyscallHandler;
import com.github.unidbg.ios.RouteMessages;
import com.sun.jna.Pointer;

import java.io.IOException;

/**
 * A socket for AF_ROUTE, which SCNetworkReachability asks for the route to an address.
 */
public final class RouteSocket extends KernelSocket {

    private static final int BUFFER_SIZE = 8192;

    private final DarwinSyscallHandler handler;

    public RouteSocket(DarwinSyscallHandler handler) {
        super(BUFFER_SIZE, BUFFER_SIZE);
        this.handler = handler;
    }

    @Override
    protected int send(byte[] data, boolean dontWait, Pointer dest_addr, int addrlen) {
        try {
            answer(RouteMessages.getRoute(data, handler.getNetworkInterfaces()));
            return data.length;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    protected boolean isConnected() {
        return true;
    }

}
