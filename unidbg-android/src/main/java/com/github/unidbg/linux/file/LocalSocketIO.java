package com.github.unidbg.linux.file;

import com.github.unidbg.Emulator;
import com.github.unidbg.file.linux.StatStructure;

/**
 * A socket of AF_LOCAL and SOCK_STREAM. What the guest connects to can be in Java: override
 * {@link #resolveHandler(String)}.
 */
public class LocalSocketIO extends LocalSocket {

    public interface SocketHandler extends Service {
        /**
         * Fills in what is to differ from any other socket.
         */
        int fstat(StatStructure stat);
    }

    private final int sdk;

    public LocalSocketIO(Emulator<?> emulator, int sdk) {
        super(emulator, SOCK_STREAM);
        this.sdk = sdk;
    }

    private SocketHandler handler;

    @Override
    public int fstat(Emulator<?> emulator, StatStructure stat) {
        int ret = super.fstat(emulator, stat);
        return handler == null ? ret : handler.fstat(stat);
    }

    /**
     * @param path of the socket, or an abstract name without its first zero
     * @return null for one that is not in Java
     */
    protected SocketHandler resolveHandler(String path) {
        if ("/dev/socket/dnsproxyd".equals(path)) {
            return new DnsProxyDaemon(sdk);
        }
        return null;
    }

    @Override
    protected final Service findService(String path) {
        handler = resolveHandler(path.trim()); // an abstract name may have zeros behind it
        return handler;
    }

}
