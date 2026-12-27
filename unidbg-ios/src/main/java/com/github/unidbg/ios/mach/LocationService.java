package com.github.unidbg.ios.mach;

import java.util.Arrays;
import java.util.List;

/**
 * locationd, which CoreLocation of a firmware asks whether the app can have the location. It is switched on, and the user was
 * not asked for this app yet.
 */
public final class LocationService extends NsXpcService {

    public static final String SERVICE_NAME = "com.apple.locationd.synchronous";

    private static final int NOT_DETERMINED = 0; // a CLAuthorizationStatus

    /**
     * Both replies have an error first.
     */
    @Override
    protected List<?> invoke(String selector, List<?> arguments) {
        switch (selector) {
            case "getLocationServicesEnabledWithReplyBlock:":
                return Arrays.asList(null, 1);
            case "getAuthorizationStatusForBundleID:orBundlePath:replyBlock:":
                return Arrays.asList(null, NOT_DETERMINED);
            default:
                return null;
        }
    }

}
