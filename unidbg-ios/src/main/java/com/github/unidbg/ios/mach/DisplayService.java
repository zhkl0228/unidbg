package com.github.unidbg.ios.mach;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * What backboardd tells an app of the screen. The requests are those of BKSDisplayServices.
 */
public final class DisplayService implements MachService {

    private static final Logger log = LoggerFactory.getLogger(DisplayService.class);

    public static final String SERVICE_NAME = "com.apple.backboard.display.services";

    private static final int START = 6001000; // which since iOS 11 no client sends

    private final int systemVersion;

    /**
     * @param systemVersion the major version of the libraries
     */
    public DisplayService(int systemVersion) {
        this.systemVersion = systemVersion;
    }

    private int getMainScreenInfoId() {
        switch (systemVersion) {
            case 7:
            case 8:
            case 9:
                return 6001003;
            case 10:
                return 6001005;
            case 11:
            case 12:
                return 6001004;
            case 13:
            case 14:
            case 15:
                return 6001007;
            case 16:
                return 6001009;
            case 17:
                return 6001011;
            case 26:
                return 6001012;
            default: // iOS 18 and 27
                return 6001013;
        }
    }

    @Override
    public MachMessage handle(MachMessage request) {
        if (request.id == START) {
            return request.createReply(Mach.KERN_SUCCESS, 1); // it is alive
        }
        if (request.id != getMainScreenInfoId()) {
            log.warn("backboardd fails for an unknown request about the display: {}", request);
            return request.createReply(Mach.MIG_BAD_ID);
        }
        int width = Float.floatToIntBits(Screen.WIDTH), height = Float.floatToIntBits(Screen.HEIGHT), scale = Float.floatToIntBits(Screen.SCALE);
        int orientation = 0; // it is as high as it is seen
        if (systemVersion < 13) {
            return request.createReply(Mach.KERN_SUCCESS, width, height, scale, orientation);
        }
        return request.createReply(Mach.KERN_SUCCESS, width, height, scale, orientation, 0, 0); // it is not one that may have no size
    }

}
