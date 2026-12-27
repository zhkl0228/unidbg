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

    // up to iOS 11, which have routines of mig in place of the methods
    private static final int GET_LOCATION_SERVICES_ENABLED = 1846894;
    private static final int GET_AUTHORIZATION_STATUS = 1846897;

    private final int offset; // of the numbers in a version of the system

    /**
     * @param systemVersion the major version of the libraries
     */
    public LocationService(int systemVersion) {
        this.offset = systemVersion == 10 ? 1 : systemVersion == 7 ? -1 : 0;
    }

    @Override
    public MachMessage handle(MachMessage request) {
        switch (request.id - offset) {
            case GET_LOCATION_SERVICES_ENABLED:
                return request.createReply(Mach.KERN_SUCCESS, 1);
            case GET_AUTHORIZATION_STATUS:
                return request.createReply(Mach.KERN_SUCCESS, NOT_DETERMINED);
            default:
                return super.handle(request);
        }
    }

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
