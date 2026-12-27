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
    private static final int GET_MAIN_SCREEN_INFO = 6001004;
    private static final int GET_MAIN_SCREEN_INFO_10 = 6001005; // before iOS 11
    private static final int GET_MAIN_SCREEN_INFO_9 = 6001003; // before iOS 10

    private final int getMainScreenInfo;

    /**
     * @param systemVersion the major version of the libraries
     */
    public DisplayService(int systemVersion) {
        this.getMainScreenInfo = systemVersion < 10 ? GET_MAIN_SCREEN_INFO_9 : systemVersion < 11 ? GET_MAIN_SCREEN_INFO_10 : GET_MAIN_SCREEN_INFO;
    }

    @Override
    public MachMessage handle(MachMessage request) {
        if (request.id == START) {
            return request.createReply(Mach.KERN_SUCCESS, 1); // it is alive
        }
        if (request.id != getMainScreenInfo) {
            log.warn("backboardd fails for an unknown request about the display: {}", request);
            return request.createReply(Mach.MIG_BAD_ID);
        }
        int orientation = 0; // it is as high as it is seen
        return request.createReply(Mach.KERN_SUCCESS, Float.floatToIntBits(Screen.WIDTH), Float.floatToIntBits(Screen.HEIGHT), Float.floatToIntBits(Screen.SCALE), orientation);
    }

}
