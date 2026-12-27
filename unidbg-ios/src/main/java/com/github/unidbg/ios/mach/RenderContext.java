package com.github.unidbg.ios.mach;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collections;

/**
 * Where an app sends what it wants to be drawn. Nothing is.
 */
final class RenderContext implements MachService {

    private static final Logger log = LoggerFactory.getLogger(RenderContext.class);

    private static final int COMMANDS = 40002;
    private static final int COMMANDS_IN_MEMORY = 40003; // when they are too large for the message

    private final RenderServer server;
    private final MachMessage registration;

    /**
     * @param registration what the client is known by
     */
    RenderContext(RenderServer server, MachMessage registration) {
        this.server = server;
        this.registration = registration;
    }

    @Override
    public MachMessage handle(MachMessage request) {
        if (request.id != COMMANDS && request.id != COMMANDS_IN_MEMORY) {
            return server.handle(request);
        }
        log.debug("commands={}", request);
        request.releaseDescriptors();
        return request.reply.isValid() ? request.createReply(false, new byte[4], Collections.emptyList()) : null; // to one that waits until it is drawn
    }

    @Override
    public void close() {
        registration.releaseDescriptors();
    }

}
