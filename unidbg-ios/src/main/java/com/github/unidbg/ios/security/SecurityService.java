package com.github.unidbg.ios.security;

import com.dd.plist.NSArray;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSObject;
import com.dd.plist.PropertyListParser;
import com.github.unidbg.ios.mach.XpcService;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * securityd, which has the keychain and decides which certificates are trusted: Security only asks it.
 */
public final class SecurityService extends XpcService {

    public static final String SERVICE_NAME = "com.apple.securityd";

    private static final int ADD = 0;
    private static final int COPY_MATCHING = 1;
    private static final int UPDATE = 2;
    private static final int DELETE = 3;
    private static final int EVALUATE_TRUST = 8;

    private static final String QUERY = "query";
    private static final String STATUS = "status";

    /**
     * The group of a program that is signed without one, which a device would not give a keychain.
     */
    private static final String DEFAULT_GROUP = "unidbg";

    private final Keychain keychain;

    /**
     * @param rootDir      has the keychain in private/var/Keychains
     * @param entitlements of the process, null for none
     */
    public SecurityService(File rootDir, byte[] entitlements) {
        this.keychain = new Keychain(new File(rootDir, "private/var/Keychains/keychain-2.plist"), getGroups(entitlements));
    }

    private static List<String> getGroups(byte[] entitlements) {
        List<String> groups = new ArrayList<>();
        if (entitlements != null) {
            NSDictionary dictionary;
            try {
                dictionary = (NSDictionary) PropertyListParser.parse(entitlements);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
            NSArray keychainGroups = (NSArray) dictionary.get("keychain-access-groups");
            if (keychainGroups != null) {
                for (NSObject group : keychainGroups.getArray()) {
                    groups.add(group.toString());
                }
            }
            NSObject identifier = dictionary.get("application-identifier");
            if (identifier != null) {
                groups.add(identifier.toString());
            }
        }
        return groups.isEmpty() ? Collections.singletonList(DEFAULT_GROUP) : groups;
    }

    @Override
    protected Map<String, Object> answer(Map<String, Object> request) {
        Map<String, Object> reply = new LinkedHashMap<>();
        int operation = ((Long) request.get("operation")).intValue();
        if (operation == EVALUATE_TRUST) {
            return new TrustEvaluation(request).evaluate();
        }
        boolean isChange = operation == UPDATE || operation == DELETE; // which only tells whether it was done
        try {
            Object result = perform(operation, request);
            if (result != null) {
                reply.put(STATUS, DerPropertyList.encode(result));
            } else if (isChange) {
                reply.put(STATUS, true);
            }
        } catch (KeychainException e) {
            if (isChange) {
                reply.put(STATUS, false);
            }
            Map<String, Object> error = new LinkedHashMap<>();
            error.put("code", e.code);
            error.put("description", e.getMessage());
            error.put("domain", e.domain);
            reply.put("error", error);
        }
        return reply;
    }

    private Object perform(int operation, Map<String, Object> request) throws KeychainException {
        switch (operation) {
            case ADD:
                return keychain.add(getQuery(request));
            case COPY_MATCHING:
                return keychain.copyMatching(getQuery(request));
            case UPDATE:
                keychain.update(getQuery(request), (Map<?, ?>) DerPropertyList.decode((byte[]) request.get("attributesToUpdate")));
                return null;
            case DELETE:
                keychain.delete(getQuery(request));
                return null;
            default:
                throw new UnsupportedOperationException("Unknown request for securityd: " + request);
        }
    }

    private static KeychainQuery getQuery(Map<String, Object> request) throws KeychainException {
        return KeychainQuery.parse((byte[]) request.get(QUERY));
    }

}
