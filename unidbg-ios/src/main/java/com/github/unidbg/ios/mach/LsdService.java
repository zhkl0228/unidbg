package com.github.unidbg.ios.mach;

import java.util.HashMap;
import java.util.Map;
import java.util.function.Supplier;

/**
 * lsd of iOS 9, which has several names for the same messages.
 */
public final class LsdService extends XpcService {

    private static final int GET_STORE = 13;
    private static final int COPY_ADVERTISING_IDENTIFIER = 21;
    private static final int COPY_VENDOR_IDENTIFIER = 22;

    private static final int VERSION = 9;

    private final IdentifierService identifiers;
    private final Supplier<byte[]> database;

    /**
     * @param database gives the types of files that the system and the app declare, in the form that the version has
     */
    public LsdService(IdentifierService identifiers, Supplier<byte[]> database) {
        this.identifiers = identifiers;
        this.database = database;
    }

    @Override
    protected Map<String, Object> answer(Map<String, Object> request) {
        switch (((Long) request.get("LSXPCMessage")).intValue()) {
            case GET_STORE: {
                Map<String, Object> reply = new HashMap<>();
                reply.put("LSStatus", 0L);
                reply.put("LSXPCKey1", database.get());
                reply.put("LSXPCKey2", getDatabaseName(VERSION));
                reply.put("LSXPCKey3", getDatabasePath(VERSION));
                return reply;
            }
            case COPY_ADVERTISING_IDENTIFIER:
                return createReply(identifiers.getAdvertisingIdentifier());
            case COPY_VENDOR_IDENTIFIER:
                return createReply(identifiers.getIdentifierForVendor());
            default:
                throw new UnsupportedOperationException("request=" + request);
        }
    }

    private static Map<String, Object> createReply(String result) {
        Map<String, Object> reply = new HashMap<>();
        reply.put("LSBoolean", true);
        reply.put("LSXPCKey1", result);
        return reply;
    }

    /**
     * @return the name of the file in which lsd keeps the database, with the number of its form
     */
    static String getDatabaseName(int systemVersion) {
        return "com.apple.LaunchServices-" + (systemVersion == 7 ? "056" : systemVersion == 8 ? "108" : "138");
    }

    static String getDatabasePath(int systemVersion) {
        return "/var/mobile/Library/Caches/" + getDatabaseName(systemVersion) + ".csstore";
    }

}
