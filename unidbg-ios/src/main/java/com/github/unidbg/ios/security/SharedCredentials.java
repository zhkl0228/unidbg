package com.github.unidbg.ios.security;

import com.dd.plist.NSArray;
import com.dd.plist.NSDictionary;
import com.dd.plist.NSObject;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The passwords that an app shares with Safari, as on a device where Safari has none and whose user does not agree to keep one.
 * Security asks for them since iOS 8. For iOS 7.1.2 src/main/native/ios/foundation/shared_credentials.m does the same.
 */
final class SharedCredentials {

    private static final String ENTITLEMENT = "com.apple.developer.associated-domains";
    private static final String PREFIX = "webcredentials:";

    private static final String SERVER = "srvr";
    private static final String PASSWORD = "spwd";

    private static final int errSecUserCanceled = -128;

    private final List<String> domains = new ArrayList<>();

    /**
     * @param entitlements of the process
     */
    SharedCredentials(NSDictionary entitlements) {
        NSArray entries = (NSArray) entitlements.get(ENTITLEMENT);
        if (entries != null) {
            for (NSObject entry : entries.getArray()) { // such as webcredentials:example.com?mode=developer
                if (entry.toString().startsWith(PREFIX)) {
                    domains.add(entry.toString().substring(PREFIX.length()).split("\\?")[0]);
                }
            }
        }
    }

    /**
     * @param server may have a port
     */
    private void checkDomain(String server) throws KeychainException {
        String host = URI.create("https://" + server).getHost();
        if (!domains.contains(host)) {
            throw new KeychainException(KeychainException.errSecMissingEntitlement, host + " not found in " + ENTITLEMENT + " entitlement");
        }
    }

    void add(Map<?, ?> query) throws KeychainException {
        checkDomain((String) query.get(SERVER));
        if (query.containsKey(PASSWORD)) { // else it is to remove one, of which there is none
            throw new KeychainException(errSecUserCanceled, "User canceled the operation.");
        }
    }

    void copy(Map<?, ?> query) throws KeychainException {
        String server = (String) query.get(SERVER);
        if (server != null) {
            checkDomain(server);
        } else if (domains.isEmpty()) {
            throw new KeychainException(KeychainException.errSecParam, "No domain provided");
        }
        throw new KeychainException(KeychainException.errSecItemNotFound, "no matching items found");
    }

}
