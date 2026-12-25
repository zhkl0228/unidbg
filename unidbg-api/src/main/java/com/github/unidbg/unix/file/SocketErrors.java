package com.github.unidbg.unix.file;

import com.github.unidbg.unix.UnixEmulator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.PortUnreachableException;
import java.util.HashMap;
import java.util.Map;

/**
 * Finds the errno of a failure of the host: the messages of the C library are all that Java tells about most of them.
 */
public final class SocketErrors {

    private static final Logger log = LoggerFactory.getLogger(SocketErrors.class);

    private SocketErrors() {
    }

    /**
     * @return one of the numbers of {@link UnixEmulator}
     */
    public static int getErrno(IOException e) {
        if (e instanceof PortUnreachableException) {
            log.debug("getErrno", e);
            return UnixEmulator.ECONNREFUSED;
        }
        String message = String.valueOf(e.getMessage());
        for (Map.Entry<String, Integer> entry : ERRORS.entrySet()) {
            if (message.startsWith(entry.getKey())) {
                log.debug("getErrno", e);
                return entry.getValue();
            }
        }
        log.warn("A socket call failed with an error without a known errno, the guest gets EIO", e);
        return UnixEmulator.EIO;
    }

    private static final Map<String, Integer> ERRORS = new HashMap<>();

    static {
        ERRORS.put("Permission denied", UnixEmulator.EACCES);
        ERRORS.put("Message too long", UnixEmulator.EMSGSIZE);
        ERRORS.put("The message is larger than the maximum supported by the underlying transport", UnixEmulator.EMSGSIZE); // Windows
        ERRORS.put("Address already in use", UnixEmulator.EADDRINUSE);
        ERRORS.put("Cannot assign requested address", UnixEmulator.EADDRNOTAVAIL);
        ERRORS.put("Can't assign requested address", UnixEmulator.EADDRNOTAVAIL); // macOS
        ERRORS.put("Network is unreachable", UnixEmulator.ENETUNREACH);
        ERRORS.put("No route to host", UnixEmulator.EHOSTUNREACH);
        ERRORS.put("Connection refused", UnixEmulator.ECONNREFUSED);
        ERRORS.put("Connection timed out", UnixEmulator.ETIMEDOUT);
        ERRORS.put("Operation timed out", UnixEmulator.ETIMEDOUT); // macOS
        ERRORS.put("Connection reset", UnixEmulator.ECONNRESET);
        ERRORS.put("An existing connection was forcibly closed", UnixEmulator.ECONNRESET); // Windows
        ERRORS.put("An established connection was aborted", UnixEmulator.ECONNRESET); // Windows
        ERRORS.put("Broken pipe", UnixEmulator.EPIPE);
        ERRORS.put("Protocol wrong type for socket", UnixEmulator.EPIPE); // macOS, while the other end closes
    }

}
