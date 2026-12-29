package com.github.unidbg.ios.mach;

import com.github.unidbg.ios.mach.XpcDictionary.Unsigned;

import java.util.HashMap;
import java.util.Map;

/**
 * secinitd, which makes the container of a program of macOS that is to run in a sandbox. libsystem_secinit asks it before anything
 * else of the program runs, and has the environment name the container as the home directory then.
 */
public final class SandboxService extends XpcService {

    public static final String SERVICE_NAME = "com.apple.secinitd";

    private static final String MESSAGE_TYPE = "SECINITD_MESSAGE_TYPE_KEY";
    private static final long REGISTRATION = 1;
    private static final long REGISTRATION_REPLY = 2;

    private final String identifier;
    private final String container;

    /**
     * @param identifier that the program is signed with
     * @param container  the path of a directory that is there
     */
    public SandboxService(String identifier, String container) {
        this.identifier = identifier;
        this.container = container;
    }

    @Override
    protected Map<String, Object> answer(Map<String, Object> request) {
        if ((Long) request.get(MESSAGE_TYPE) != REGISTRATION) {
            throw new UnsupportedOperationException("Unknown request for " + SERVICE_NAME + ": " + request);
        }
        Map<String, Object> reply = new HashMap<>();
        reply.put(MESSAGE_TYPE, new Unsigned(REGISTRATION_REPLY));
        reply.put("SECINITD_REPLY_MESSAGE_VERSION_NUMBER_KEY", 2L);
        reply.put("SECINITD_REPLY_MESSAGE_CONTAINER_ID_KEY", identifier);
        reply.put("SECINITD_REPLY_MESSAGE_CONTAINER_ROOT_PATH_KEY", container);
        reply.put("SECINITD_REPLY_MESSAGE_SANDBOX_PROFILE_DATA_KEY", new byte[0]); // the library only gives them to the kernel, as the next one
        reply.put("SECINITD_REPLY_MESSAGE_CONTAINER_ROOT_EXTENSION_KEY", "container");
        return reply;
    }

}
