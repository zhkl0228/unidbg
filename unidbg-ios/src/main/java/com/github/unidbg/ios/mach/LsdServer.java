package com.github.unidbg.ios.mach;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.function.Supplier;

/**
 * lsd of iOS 7 and 8, which has mig routines.
 */
public final class LsdServer implements MachService, Mach {

    public static final String SERVICE_NAME = "com.apple.lsd";

    private static final int REGISTER_ITEM_INFO = 14002;
    private static final int GET_STORE = 14007;
    private static final int GET_ADVERTISING_IDENTIFIER = 14020; // iOS 7 has one routine more before it, and so the next ones
    private static final int GET_VENDOR_IDENTIFIER = 14021;

    private static final int NOT_AN_APPLICATION = -10811; // kLSNotAnApplicationErr

    private static final int NAME_SIZE = 256;
    private static final int PATH_SIZE = 1024;

    private final IdentifierService identifiers;
    private final Supplier<byte[]> database;
    private final int systemVersion;

    /**
     * @param database gives the types of files that the system and the app declare, in the form that the version has
     */
    public LsdServer(IdentifierService identifiers, Supplier<byte[]> database, int systemVersion) {
        this.identifiers = identifiers;
        this.database = database;
        this.systemVersion = systemVersion;
    }

    @Override
    public MachMessage handle(MachMessage request) {
        switch (request.id > GET_STORE && systemVersion == 7 ? request.id - 1 : request.id) {
            case REGISTER_ITEM_INFO: // a process has it register every bundle that somebody asks about
                return request.createReply(KERN_SUCCESS, NOT_AN_APPLICATION, 0, 0); // without its number in the store, which did not change
            case GET_STORE:
                return createStoreReply(request, database.get());
            case GET_ADVERTISING_IDENTIFIER:
                return createReply(request, identifiers.getAdvertisingIdentifier());
            case GET_VENDOR_IDENTIFIER:
                return createReply(request, identifiers.getIdentifierForVendor());
            default:
                throw new UnsupportedOperationException("Unknown message to lsd: " + request);
        }
    }

    private MachMessage createStoreReply(MachMessage request, byte[] store) {
        int start = MachMessage.COUNT_SIZE + MessageDescriptor.Memory.SIZE + MachMessage.NDR_SIZE;
        ByteBuffer body = MachMessage.allocate(start + NAME_SIZE + PATH_SIZE + 8).putInt(1);
        body.position(start - MachMessage.NDR_SIZE);
        MachMessage.putNdr(body).put(LsdService.getDatabaseName(systemVersion).getBytes(StandardCharsets.UTF_8));
        body.position(start + NAME_SIZE);
        body.put(LsdService.getDatabasePath(systemVersion).getBytes(StandardCharsets.UTF_8));
        body.position(start + NAME_SIZE + PATH_SIZE);
        body.putInt(store.length).putInt(KERN_SUCCESS);
        return request.createReply(true, body.array(), Collections.singletonList(new MessageDescriptor.Memory(MachMessage.COUNT_SIZE, store, MACH_MSG_VIRTUAL_COPY)));
    }

    private static MachMessage createReply(MachMessage request, String identifier) {
        ByteBuffer body = MachMessage.allocate(MachMessage.NDR_SIZE + 4 + NAME_SIZE);
        MachMessage.putNdr(body).putInt(KERN_SUCCESS).put(identifier.getBytes(StandardCharsets.UTF_8));
        return request.createReply(false, body.array(), Collections.emptyList());
    }

}
